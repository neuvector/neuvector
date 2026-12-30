package kv

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/neuvector/neuvector/share"
	"github.com/neuvector/neuvector/share/cluster"
	"github.com/neuvector/neuvector/share/utils"
)

const (
	testRegName = "reg"
	testImageID = "img"
)

var (
	imgStateKey = share.CLUSRegistryImageStateKey(testRegName, testImageID)
	imgDataKey  = share.CLUSRegistryImageDataKey(testRegName, testImageID)
)

// recordSleeps replaces reportSleep with one that records the requested
// durations instead of sleeping.
func recordSleeps(t *testing.T) *[]time.Duration {
	t.Helper()
	orig := reportSleep
	t.Cleanup(func() { reportSleep = orig })
	var sleeps []time.Duration
	reportSleep = func(d time.Duration) { sleeps = append(sleeps, d) }
	return &sleeps
}

func decodeStoredReport(t *testing.T, key string) *share.CLUSScanReport {
	t.Helper()
	gz, err := getReport(key)
	require.NoError(t, err)
	uzb := utils.GunzipBytes(gz)
	require.NotNil(t, uzb)
	var got share.CLUSScanReport
	require.NoError(t, gob.NewDecoder(bytes.NewBuffer(uzb)).Decode(&got))
	return &got
}

func largeTestReport(report *share.CLUSScanReport) {
	for i := 0; i < 500; i++ {
		report.Vuls = append(report.Vuls, &share.ScanVulnerability{Name: fmt.Sprintf("CVE-2026-%05d", i), PackageName: fmt.Sprintf("pkg-%d", i)})
	}
}

// taggedPair returns a summary and report that both carry tag, so a stored pair
// shows whether its summary and report come from the same save.
func taggedPair(tag string, large bool) (*share.CLUSRegistryImageSummary, *share.CLUSScanReport) {
	sum := &share.CLUSRegistryImageSummary{ImageID: testImageID, Status: "finished", Author: tag}
	report := &share.CLUSScanReport{Registry: testRegName, Repository: tag}
	if large {
		largeTestReport(report)
	}
	return sum, report
}

func saveTagged(tag string, large bool) error {
	sum, report := taggedPair(tag, large)
	return clusterHelper{}.PutRegistryImageSummaryAndReport(testRegName, testImageID, "", sum, report, nil)
}

// requireStoredPair checks that the stored summary and report are both tagged want.
func requireStoredPair(t *testing.T, want string) {
	t.Helper()
	v, err := kvGet(imgStateKey)
	require.NoError(t, err)
	var sum share.CLUSRegistryImageSummary
	require.NoError(t, json.Unmarshal(v, &sum))
	require.Equal(t, want, sum.Author)
	require.Equal(t, want, decodeStoredReport(t, imgDataKey).Repository, "the summary must sit beside its own report")
}

// storedPair is the test image's stored summary, with its revision, and report
// root.
type storedPair struct {
	sum, root string
	rev       uint64
}

func readStoredPair(t *testing.T) storedPair {
	t.Helper()
	sum, rev, err := kvGetRev(imgStateKey)
	require.NoError(t, err)
	root, _, err := kvGetRev(imgDataKey)
	require.NoError(t, err)
	return storedPair{sum: string(sum), root: string(root), rev: rev}
}

// chunkGens returns the generations that have chunks under the test image's report.
func chunkGens(store map[string][]byte) []string {
	seen := map[string]bool{}
	for k := range store {
		if rest, ok := strings.CutPrefix(k, imgDataKey+"/"); ok {
			gen, _, _ := strings.Cut(rest, "/")
			seen[gen] = true
		}
	}
	gens := make([]string, 0, len(seen))
	for gen := range seen {
		gens = append(gens, gen)
	}
	sort.Strings(gens)
	return gens
}

func TestPutSummaryAndReportRetriesTransientFailure(t *testing.T) {
	withMemKV(t, 1<<20)
	sleeps := recordSleeps(t)
	memPublish := kvPublishPair
	calls := 0
	kvPublishPair = func(p reportPair) (bool, error) {
		if calls++; calls == 1 {
			return false, errors.New("transient")
		}
		return memPublish(p)
	}

	require.NoError(t, saveTagged("new", false))
	requireStoredPair(t, "new")
	assert.Equal(t, []time.Duration{time.Second}, *sleeps)
}

func TestPutSummaryAndReportGivesUpAfterThreeAttempts(t *testing.T) {
	withMemKV(t, 1<<20)
	sleeps := recordSleeps(t)
	require.NoError(t, saveTagged("old", false))
	before := readStoredPair(t)
	calls := 0
	kvPublishPair = func(reportPair) (bool, error) {
		calls++
		return false, errors.New("down")
	}

	err := saveTagged("new", false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to store scan report")
	assert.Equal(t, 3, calls)
	assert.Equal(t, []time.Duration{time.Second, 2 * time.Second}, *sleeps)
	assert.Equal(t, before, readStoredPair(t))
}

// A save that fails before it publishes leaves the published pair as it was:
// the same summary revision beside the same report.
func TestReportSaveFailureKeepsPublishedPair(t *testing.T) {
	store := withMemKV(t, 1024)
	recordSleeps(t)
	require.NoError(t, saveTagged("old", true))
	before, keys := readStoredPair(t), storeKeys(store)

	memPutBinary := kvPutBinary
	chunks := 0
	kvPutBinary = func(key string, value []byte) error {
		if chunks++; chunks >= 2 {
			return errors.New("down")
		}
		return memPutBinary(key, value)
	}
	require.Error(t, saveTagged("new", true))

	assert.Equal(t, before, readStoredPair(t))
	assert.Equal(t, keys, storeKeys(store), "chunks of the failed save must be deleted")
}

// Another save changed the pair while this one staged its report. This one
// must not publish, must not retry, and must delete its chunks.
func TestReportSaveRejectedWhenAnotherSaveChangedThePair(t *testing.T) {
	cases := []struct {
		name  string
		key   string
		value []byte
	}{
		{name: "summary", key: imgStateKey, value: []byte(`{"author":"other"}`)},
		{name: "report", key: imgDataKey, value: fakeGz(10)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			store := withMemKV(t, 1024)
			sleeps := recordSleeps(t)
			require.NoError(t, saveTagged("old", true))
			gens := chunkGens(store)
			memPutBinary := kvPutBinary
			kvPutBinary = func(key string, value []byte) error {
				if !bytes.Equal(store[c.key], c.value) {
					require.NoError(t, kvPut(c.key, c.value))
				}
				return memPutBinary(key, value)
			}

			assert.ErrorIs(t, saveTagged("new", true), ErrScanReportSuperseded)
			assert.Empty(t, *sleeps)
			assert.Equal(t, c.value, store[c.key], "the other save's write must be kept")
			assert.Equal(t, gens, chunkGens(store), "the rejected save's chunks must be deleted")
		})
	}
}

// Consul can commit a transaction without returning a response. apply() then
// resends it, and the resend fails or is rejected. The save committed.
func TestReportSaveCommittedWithoutResponse(t *testing.T) {
	for _, large := range []bool{false, true} {
		for name, resendErr := range map[string]error{"resend fails": errors.New("timeout"), "resend rejected": nil} {
			t.Run(fmt.Sprintf("large=%v/%s", large, name), func(t *testing.T) {
				store := withMemKV(t, 1024)
				sleeps := recordSleeps(t)
				require.NoError(t, saveTagged("old", large))
				memPublish := kvPublishPair
				kvPublishPair = func(p reportPair) (bool, error) {
					ok, err := memPublish(p)
					require.True(t, ok)
					require.NoError(t, err)
					return false, resendErr
				}

				require.NoError(t, saveTagged("new", large))
				requireStoredPair(t, "new")
				assert.Empty(t, *sleeps)
				if large {
					assert.Equal(t, []string{committedGen(t, store, imgDataKey)}, chunkGens(store),
						"the published chunks must be kept and the replaced ones deleted")
				}
			})
		}
	}
}

// The first attempt commits without a response, and its pair can't be read
// right after. The next attempt is rejected and finds the first one's pair.
func TestReportSaveFindsAnEarlierAttemptsCommit(t *testing.T) {
	store := withMemKV(t, 1024)
	sleeps := recordSleeps(t)
	require.NoError(t, saveTagged("old", true))
	memPublish, memGetRev := kvPublishPair, kvGetRev
	publishes, failRead := 0, false
	kvPublishPair = func(p reportPair) (bool, error) {
		ok, err := memPublish(p)
		if publishes++; publishes == 1 {
			require.True(t, ok)
			failRead = true
			return false, errors.New("timeout")
		}
		return ok, err
	}
	kvGetRev = func(key string) ([]byte, uint64, error) {
		if failRead {
			failRead = false
			return nil, 0, errors.New("down")
		}
		return memGetRev(key)
	}

	require.NoError(t, saveTagged("new", true))
	assert.Equal(t, 2, publishes)
	assert.Len(t, *sleeps, 1)
	requireStoredPair(t, "new")
	assert.Equal(t, []string{committedGen(t, store, imgDataKey)}, chunkGens(store), "the second attempt's chunks must be deleted")
}

// A publish whose outcome is unknown may still commit, so its chunks are kept
// for cleanup.
func TestReportSaveUnknownOutcomeKeepsChunks(t *testing.T) {
	store := withMemKV(t, 1024)
	recordSleeps(t)
	require.NoError(t, saveTagged("old", true))
	before, gens := readStoredPair(t), chunkGens(store)
	kvPublishPair = func(reportPair) (bool, error) { return false, errors.New("timeout") }

	require.Error(t, saveTagged("new", true))
	assert.Equal(t, before, readStoredPair(t))
	assert.Len(t, chunkGens(store), len(gens)+3, "each attempt's chunks must be kept")
}

// A summary that doesn't fit beside even a pointer fails at once and leaves
// nothing behind.
func TestReportSaveSummaryTooLarge(t *testing.T) {
	store := withMemKV(t, 1024)
	sleeps := recordSleeps(t)
	require.NoError(t, saveTagged("old", true))
	before, gens := readStoredPair(t), chunkGens(store)

	sum, report := taggedPair("new", true)
	sum.Author = strings.Repeat("a", 1024)
	err := clusterHelper{}.PutRegistryImageSummaryAndReport(testRegName, testImageID, "", sum, report, nil)
	require.ErrorIs(t, err, errReportPairTooBig)
	assert.Empty(t, *sleeps)
	assert.Equal(t, before, readStoredPair(t))
	assert.Equal(t, gens, chunkGens(store))
}

// A report is stored inline only if it fits one transaction with its summary.
func TestReportSaveInlineOnlyWhenThePairFits(t *testing.T) {
	cases := []struct {
		name   string
		size   int
		inline bool
	}{
		{name: "pair fits", size: 100, inline: true},
		{name: "value fits, request doesn't", size: 3000},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			store := withMemKV(t, 1<<20)
			cluster.KVTxnSizeMax = 4096
			gz := fakeGz(c.size)

			require.NoError(t, putReportPair(imgStateKey, imgDataKey, []byte(`{}`), gz, nil, nil))
			assert.Equal(t, c.inline, isGzip(store[imgDataKey]))
			got, err := getReport(imgDataKey)
			require.NoError(t, err)
			assert.Equal(t, gz, got)
		})
	}
}

// kvWriters are the KV writes a save makes, so tests can intercept all of them.
type kvWriters struct {
	putBinary func(string, []byte) error
	publish   func(reportPair) (bool, error)
}

func currentWriters() kvWriters {
	return kvWriters{putBinary: kvPutBinary, publish: kvPublishPair}
}

func (w kvWriters) install() {
	kvPutBinary, kvPublishPair = w.putBinary, w.publish
}

// interceptWrites installs writers around mem. hook runs the n-th write
// (0-based) and returns its error.
func interceptWrites(mem kvWriters, hook func(n int, write func() error) error) *int {
	n := 0
	call := func(write func() error) error {
		i := n
		n++
		return hook(i, write)
	}
	kvWriters{
		putBinary: func(k string, v []byte) error { return call(func() error { return mem.putBinary(k, v) }) },
		publish: func(p reportPair) (bool, error) {
			ok := false
			if err := call(func() (err error) { ok, err = mem.publish(p); return err }); err != nil {
				return false, err
			}
			return ok, nil
		},
	}.install()
	return &n
}

// A save can fail at any write, once or for good, or lose the response of a
// write that committed. Readers must find the old pair untouched, or the new one.
func TestReportSaveFaultsNeverMixPairs(t *testing.T) {
	type fault struct {
		name  string
		hit   func(n, k int) bool
		lands bool
	}
	faults := []fault{
		{name: "fails once", hit: func(n, k int) bool { return n == k }},
		{name: "fails from then on", hit: func(n, k int) bool { return n >= k }},
		{name: "response lost", hit: func(n, k int) bool { return n == k }, lands: true},
	}
	for _, large := range []bool{false, true} {
		for _, f := range faults {
			for k := 0; ; k++ {
				writes := 0
				t.Run(fmt.Sprintf("large=%v/%s/write %d", large, f.name, k), func(t *testing.T) {
					withMemKV(t, 1024)
					recordSleeps(t)
					require.NoError(t, saveTagged("old", large))
					before := readStoredPair(t)

					n := interceptWrites(currentWriters(), func(n int, write func() error) error {
						if !f.hit(n, k) {
							return write()
						}
						if f.lands {
							_ = write()
						}
						return errors.New("down")
					})
					_ = saveTagged("new", large)
					writes = *n

					if readStoredPair(t) != before {
						requireStoredPair(t, "new")
					}
				})
				if k >= writes {
					break
				}
			}
		}
	}
}

// A save that lost the repo scan lock can pause at any write while the save
// that took the lock runs to the end. The lock holder's pair must be the one
// stored.
func TestReportSaveInterleavedWithLockHolder(t *testing.T) {
	for _, large := range []bool{false, true} {
		for _, after := range []bool{false, true} {
			for k := 0; ; k++ {
				writes := 0
				t.Run(fmt.Sprintf("large=%v/after=%v/write %d", large, after, k), func(t *testing.T) {
					withMemKV(t, 1024)
					recordSleeps(t)
					require.NoError(t, saveTagged("old", large))

					mem := currentWriters()
					var holderErr error
					holderRan := false
					runHolder := func() {
						holderRan = true
						hooked := currentWriters()
						mem.install()
						holderErr = saveTagged("holder", large)
						hooked.install()
					}
					n := interceptWrites(mem, func(n int, write func() error) error {
						if n == k && !after {
							runHolder()
						}
						err := write()
						if n == k && after {
							runHolder()
						}
						return err
					})
					pausedErr := saveTagged("paused", large)
					writes = *n
					if !holderRan {
						return
					}

					require.NoError(t, holderErr, "the lock holder's save must succeed")
					if pausedErr != nil {
						assert.ErrorIs(t, pausedErr, ErrScanReportSuperseded)
					}
					requireStoredPair(t, "holder")
				})
				if k >= writes {
					break
				}
			}
		}
	}
}

func TestDeleteSummaryAndReportKeepsSummaryWhenReportDeleteFails(t *testing.T) {
	store := withMemKV(t, 64)
	dataKey := share.CLUSRegistryImageDataKey(testRegName, testImageID)
	stateKey := share.CLUSRegistryImageStateKey(testRegName, testImageID)
	require.NoError(t, putReport(dataKey, fakeGz(500)))
	require.NoError(t, kvPut(stateKey, []byte(`{"status":"finished"}`)))

	kvDeleteImage = func(string, uint64, string, uint64, string, cluster.LockInterface) error { return errors.New("down") }

	require.Error(t, clusterHelper{}.DeleteRegistryImageSummaryAndReport(testRegName, testImageID, "", nil, nil))
	assert.Contains(t, store, stateKey, "the summary must stay so cleanup selects the image again")
	got, err := getReport(dataKey)
	require.NoError(t, err)
	require.NotEmpty(t, got, "a retained Finished summary must keep its report")
}

func TestRepoScanPublicationUsesMergedSummaryRevision(t *testing.T) {
	withMemKV(t, 1024)
	m := clusterHelper{}
	require.NoError(t, saveTagged("first", false))
	sum, rev, err := m.GetRegistryImageSummaryRev(testRegName, testImageID)
	require.NoError(t, err)
	require.Equal(t, "first", sum.Author)
	require.NoError(t, saveTagged("second", false))
	sum.Author = "stale merge"
	err = m.PutRegistryImageSummaryAndReportRev(testRegName, testImageID, "", sum, &share.CLUSScanReport{}, nil, &rev)
	require.ErrorIs(t, err, ErrScanReportSuperseded)
	value, report, err := m.GetRegistryImageSummaryAndReport(testRegName, testImageID)
	require.NoError(t, err)
	require.Contains(t, string(value), `"author":"second"`)
	require.Equal(t, "second", report.Repository)
}

func TestRegistryTagRemovalRejectsStaleCandidate(t *testing.T) {
	withMemKV(t, 1024)
	m := clusterHelper{}
	old := &share.CLUSRegistryImageSummary{ImageID: testImageID, Author: "old", Images: []share.CLUSImage{{Tag: "first"}, {Tag: "second"}}}
	newer := *old
	newer.Author = "newer"
	require.NoError(t, m.PutRegistryImageSummaryAndReport(testRegName, testImageID, "", &newer, &share.CLUSScanReport{}, nil))
	updated := *old
	updated.Images = old.Images[1:]
	require.ErrorIs(t, m.UpdateRegistryImageTags(testRegName, testImageID, "", old, &updated), ErrScanReportSuperseded)
	stored, _, err := m.GetRegistryImageSummaryRev(testRegName, testImageID)
	require.NoError(t, err)
	require.Equal(t, newer, *stored)

	// Even a matching candidate can be superseded between the read and write.
	put := kvPutRev
	kvPutRev = func(key string, value []byte, rev uint64) error {
		require.NoError(t, saveTagged("concurrent", false))
		return put(key, value, rev)
	}
	updated.Author = newer.Author
	require.ErrorIs(t, m.UpdateRegistryImageTags(testRegName, testImageID, "", stored, &updated), ErrScanReportSuperseded)
	value, report, err := m.GetRegistryImageSummaryAndReport(testRegName, testImageID)
	require.NoError(t, err)
	require.Contains(t, string(value), `"author":"concurrent"`)
	require.Equal(t, "concurrent", report.Repository)
}

func TestDeleteSummaryComparesTimestampInstants(t *testing.T) {
	withMemKV(t, 1024)
	sum := &share.CLUSRegistryImageSummary{ImageID: testImageID,
		CreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.FixedZone("UTC offset", 0))}
	m := clusterHelper{}
	require.NoError(t, m.PutRegistryImageSummaryAndReport(testRegName, testImageID, "", sum, &share.CLUSScanReport{}, nil))
	stale := *sum
	stale.CreatedAt = stale.CreatedAt.Add(time.Second)
	require.ErrorIs(t, m.DeleteRegistryImageSummaryAndReport(testRegName, testImageID, "", &stale, nil), ErrScanReportSuperseded)
	require.NoError(t, m.DeleteRegistryImageSummaryAndReport(testRegName, testImageID, "", sum, nil))
}

func TestDeleteSummaryAndReportDeletesBoth(t *testing.T) {
	store := withMemKV(t, 64)
	dataKey := share.CLUSRegistryImageDataKey(testRegName, testImageID)
	stateKey := share.CLUSRegistryImageStateKey(testRegName, testImageID)
	require.NoError(t, putReport(dataKey, fakeGz(500)))
	require.NoError(t, putReport(dataKey+"2", fakeGz(500)))
	require.NoError(t, kvPut(stateKey, []byte(`{"status":"finished"}`)))

	require.NoError(t, clusterHelper{}.DeleteRegistryImageSummaryAndReport(testRegName, testImageID, "", nil, nil))
	for _, k := range storeKeys(store) {
		assert.True(t, strings.HasPrefix(k, dataKey+"2"), "unexpected key left: %s", k)
	}
}

// A pair read across a publication returns one published pair, never the
// previous summary with the new report.
func TestGetRegistryImageSummaryAndReport(t *testing.T) {
	read := func(t *testing.T) (string, *share.CLUSScanReport, error) {
		value, report, err := clusterHelper{}.GetRegistryImageSummaryAndReport(testRegName, testImageID)
		if value == nil {
			return "", report, err
		}
		var sum share.CLUSRegistryImageSummary
		require.NoError(t, json.Unmarshal(value, &sum))
		return sum.Author, report, err
	}
	// publishOnReportRead publishes the pair tagged tag when the report is read, times times.
	publishOnReportRead := func(t *testing.T, tag string, times int) {
		memGet := kvGet
		kvGet = func(key string) ([]byte, error) {
			if key == imgDataKey && times > 0 {
				times--
				require.NoError(t, saveTagged(tag, true))
			}
			return memGet(key)
		}
	}

	t.Run("published between the reads", func(t *testing.T) {
		withMemKV(t, 1024)
		require.NoError(t, saveTagged("A", true))
		publishOnReportRead(t, "B", 1)
		author, report, err := read(t)
		require.NoError(t, err)
		assert.Equal(t, "B", author)
		assert.Equal(t, "B", report.Repository)
	})
	t.Run("keeps changing", func(t *testing.T) {
		withMemKV(t, 1024)
		require.NoError(t, saveTagged("A", true))
		publishOnReportRead(t, "B", 3)
		_, report, err := read(t)
		require.Error(t, err)
		assert.Nil(t, report)
	})
	t.Run("no summary", func(t *testing.T) {
		withMemKV(t, 1024)
		_, _, err := read(t)
		require.ErrorIs(t, err, cluster.ErrKeyNotFound)
	})
	t.Run("no report", func(t *testing.T) {
		withMemKV(t, 1024)
		require.NoError(t, kvPut(imgStateKey, []byte(`{"author":"A"}`)))
		author, report, err := read(t)
		require.NoError(t, err)
		assert.Equal(t, "A", author)
		assert.Nil(t, report)
	})
}

// A missing report and one that can't be read are different: a partial scan
// merges into the first, and must not treat the second as empty.
func TestReadScanReport(t *testing.T) {
	const key = "scan/data/report"
	m := clusterHelper{}

	t.Run("missing", func(t *testing.T) {
		withMemKV(t, 1024)
		report, err := m.ReadScanReport(key)
		require.NoError(t, err)
		require.Nil(t, report)
	})

	unreadable := map[string][]byte{
		"missing chunk": []byte(`{"g":"1700000000-gen","n":1}`),
		"bad pointer":   []byte("junk"),
		"bad gzip":      {0x1f, 0x8b, 0x00},
		"bad content":   utils.GzipBytes([]byte("junk")),
	}
	for name, value := range unreadable {
		t.Run(name, func(t *testing.T) {
			store := withMemKV(t, 1024)
			store[key] = value
			report, err := m.ReadScanReport(key)
			require.Error(t, err)
			require.Nil(t, report)
		})
	}
}
