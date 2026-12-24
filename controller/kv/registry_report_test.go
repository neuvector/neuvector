package kv

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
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

func testSummaryAndReport() (*share.CLUSRegistryImageSummary, *share.CLUSScanReport) {
	sum := &share.CLUSRegistryImageSummary{ImageID: testImageID, Status: "finished"}
	report := &share.CLUSScanReport{Registry: testRegName, Repository: "repo", Tag: "tag"}
	return sum, report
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

func TestPutSummaryAndReportRetriesTransientFailure(t *testing.T) {
	store := withMemKV(t, 1<<20)
	sleeps := recordSleeps(t)

	memPutRev := kvPutRev
	calls := 0
	kvPutRev = func(key string, value []byte, rev uint64) error {
		calls++
		if calls == 1 {
			return errors.New("transient")
		}
		return memPutRev(key, value, rev)
	}

	sum, report := testSummaryAndReport()
	require.NoError(t, clusterHelper{}.PutRegistryImageSummaryAndReport(testRegName, testImageID, "", sum, report))

	var gotSum share.CLUSRegistryImageSummary
	require.NoError(t, json.Unmarshal(store[share.CLUSRegistryImageStateKey(testRegName, testImageID)], &gotSum))
	assert.Equal(t, sum.Status, gotSum.Status)
	assert.Equal(t, report.Repository, decodeStoredReport(t, share.CLUSRegistryImageDataKey(testRegName, testImageID)).Repository)
	assert.Equal(t, []time.Duration{time.Second}, *sleeps)
}

func TestPutSummaryAndReportGivesUpAfterThreeAttempts(t *testing.T) {
	store := withMemKV(t, 1<<20)
	sleeps := recordSleeps(t)

	stateKey := share.CLUSRegistryImageStateKey(testRegName, testImageID)
	oldSum := []byte(`{"image_id":"img","status":"scanning"}`)
	store[stateKey] = oldSum

	calls := 0
	kvPutRev = func(key string, value []byte, rev uint64) error {
		calls++
		return errors.New("down")
	}

	sum, report := testSummaryAndReport()
	err := clusterHelper{}.PutRegistryImageSummaryAndReport(testRegName, testImageID, "", sum, report)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to store scan report")
	assert.Equal(t, 3, calls)
	assert.Equal(t, []time.Duration{time.Second, 2 * time.Second}, *sleeps)
	assert.Equal(t, oldSum, store[stateKey])
}

func TestPutSummaryAndReportWritesSummaryLast(t *testing.T) {
	withMemKV(t, 1024) // the summary fits; the report below is chunked
	recordSleeps(t)

	memPutBinary, memPutBinaryRev, memPutRev := kvPutBinary, kvPutBinaryRev, kvPutRev
	var order []string
	kvPutBinary = func(key string, value []byte) error {
		order = append(order, key)
		return memPutBinary(key, value)
	}
	kvPutBinaryRev = func(key string, value []byte, rev uint64) error {
		order = append(order, key)
		return memPutBinaryRev(key, value, rev)
	}
	kvPutRev = func(key string, value []byte, rev uint64) error {
		order = append(order, key)
		return memPutRev(key, value, rev)
	}

	sum, report := testSummaryAndReport()
	for i := 0; i < 500; i++ {
		report.Vuls = append(report.Vuls, &share.ScanVulnerability{Name: fmt.Sprintf("CVE-2026-%05d", i), PackageName: fmt.Sprintf("pkg-%d", i)})
	}
	require.NoError(t, clusterHelper{}.PutRegistryImageSummaryAndReport(testRegName, testImageID, "", sum, report))

	dataKey := share.CLUSRegistryImageDataKey(testRegName, testImageID)
	stateKey := share.CLUSRegistryImageStateKey(testRegName, testImageID)
	require.GreaterOrEqual(t, len(order), 3, "expected chunk, pointer and summary writes: %v", order)
	assert.Equal(t, stateKey, order[len(order)-1])
	assert.Equal(t, dataKey, order[len(order)-2], "pointer must be written right before the summary")
	assert.Equal(t, report.Repository, decodeStoredReport(t, dataKey).Repository)
}

// summaryStatus decodes the status of a stored summary value.
func summaryStatus(t *testing.T, value []byte) string {
	t.Helper()
	var sum share.CLUSRegistryImageSummary
	require.NoError(t, json.Unmarshal(value, &sum))
	return sum.Status
}

func largeTestReport(report *share.CLUSScanReport) {
	for i := 0; i < 500; i++ {
		report.Vuls = append(report.Vuls, &share.ScanVulnerability{Name: fmt.Sprintf("CVE-2026-%05d", i), PackageName: fmt.Sprintf("pkg-%d", i)})
	}
}

// A reader must never see Finished beside the previous report: the summary is
// marked Scanning before the report is replaced.
func TestPutSummaryAndReportMarksScanningBeforeReport(t *testing.T) {
	withMemKV(t, 1024)
	recordSleeps(t)

	dataKey := share.CLUSRegistryImageDataKey(testRegName, testImageID)
	stateKey := share.CLUSRegistryImageStateKey(testRegName, testImageID)
	memPutRev, memPutBinary, memPutBinaryRev := kvPutRev, kvPutBinary, kvPutBinaryRev
	var writes []string
	record := func(key string, value []byte) {
		switch {
		case key == stateKey:
			writes = append(writes, "summary:"+summaryStatus(t, value))
		case key == dataKey:
			writes = append(writes, "pointer")
		case strings.HasPrefix(key, dataKey+"/"):
			if len(writes) == 0 || writes[len(writes)-1] != "chunks" {
				writes = append(writes, "chunks")
			}
		}
	}
	kvPutRev = func(key string, value []byte, rev uint64) error {
		record(key, value)
		return memPutRev(key, value, rev)
	}
	kvPutBinary = func(key string, value []byte) error { record(key, value); return memPutBinary(key, value) }
	kvPutBinaryRev = func(key string, value []byte, rev uint64) error {
		record(key, value)
		return memPutBinaryRev(key, value, rev)
	}

	sum, report := testSummaryAndReport()
	largeTestReport(report)
	require.NoError(t, clusterHelper{}.PutRegistryImageSummaryAndReport(testRegName, testImageID, "", sum, report))

	assert.Equal(t, []string{"summary:scanning", "chunks", "pointer", "summary:finished"}, writes)
	assert.Equal(t, "finished", sum.Status, "the caller's summary must not be changed")
}

// failSummaryWrites makes every write of a summary with the given status fail.
func failSummaryWrites(t *testing.T, stateKey, status string) {
	t.Helper()
	memPutRev := kvPutRev
	kvPutRev = func(key string, value []byte, rev uint64) error {
		if key == stateKey && summaryStatus(t, value) == status {
			return errors.New("down")
		}
		return memPutRev(key, value, rev)
	}
}

// A save that lost the repo scan lock keeps running. Whatever it writes after
// another save replaced the summary must not overwrite that summary, and it
// must not publish its report under it.
func TestPutSummaryAndReportStopsWhenAnotherSaveReplacesSummary(t *testing.T) {
	dataKey := share.CLUSRegistryImageDataKey(testRegName, testImageID)
	stateKey := share.CLUSRegistryImageStateKey(testRegName, testImageID)
	other := []byte(`{"image_id":"img","status":"scanning","author":"other save"}`)

	cases := []struct {
		name string
		// hook makes another save write its summary at some point of this save.
		hook            func(t *testing.T)
		wantOldReport   bool
		wantNoOwnChunks bool
	}{
		{
			name: "while the report chunks are written",
			hook: func(t *testing.T) {
				memPutBinary, memPut := kvPutBinary, kvPut
				done := false
				kvPutBinary = func(key string, value []byte) error {
					if !done && strings.HasPrefix(key, dataKey+"/") {
						done = true
						require.NoError(t, memPut(stateKey, other))
					}
					return memPutBinary(key, value)
				}
			},
			wantOldReport:   true,
			wantNoOwnChunks: true,
		},
		{
			name: "after the report is published",
			hook: func(t *testing.T) {
				memPutBinaryRev, memPut := kvPutBinaryRev, kvPut
				kvPutBinaryRev = func(key string, value []byte, rev uint64) error {
					err := memPutBinaryRev(key, value, rev)
					if key == dataKey && err == nil {
						require.NoError(t, memPut(stateKey, other))
					}
					return err
				}
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			store := withMemKV(t, 1024)
			sleeps := recordSleeps(t)
			oldReport := fakeGz(10)
			require.NoError(t, putReport(dataKey, oldReport))
			c.hook(t)

			sum, report := testSummaryAndReport()
			largeTestReport(report)
			err := clusterHelper{}.PutRegistryImageSummaryAndReport(testRegName, testImageID, "", sum, report)

			assert.ErrorIs(t, err, ErrScanReportSuperseded)
			assert.Equal(t, string(other), string(store[stateKey]), "another save's summary must not be overwritten")
			assert.Empty(t, *sleeps, "a save whose summary was replaced must not retry")
			if c.wantOldReport {
				assert.Equal(t, oldReport, store[dataKey], "the report must not be published under another save's summary")
			}
			if c.wantNoOwnChunks {
				assert.Equal(t, []string{dataKey, stateKey}, storeKeys(store), "chunks no pointer refers to must be deleted")
			}
		})
	}
}

// The same lost response on the final summary write: the save committed, so it
// must succeed rather than report that another save replaced the summary.
func TestPutSummaryAndReportFinalSummaryWithLostResponse(t *testing.T) {
	store := withMemKV(t, 1<<20)
	sleeps := recordSleeps(t)
	stateKey := share.CLUSRegistryImageStateKey(testRegName, testImageID)

	memPutRev := kvPutRev
	kvPutRev = func(key string, value []byte, rev uint64) error {
		if key == stateKey && summaryStatus(t, value) == "finished" {
			require.NoError(t, memPutRev(key, value, rev))
			return cluster.ErrPutCAS
		}
		return memPutRev(key, value, rev)
	}

	sum, report := testSummaryAndReport()
	require.NoError(t, clusterHelper{}.PutRegistryImageSummaryAndReport(testRegName, testImageID, "", sum, report))
	assert.Equal(t, "finished", summaryStatus(t, store[stateKey]))
	assert.Empty(t, *sleeps)
}

// cluster.PutRev retries a put whose response was lost; the retry then fails the
// check-and-set although the first put committed. The marker is ours, so the
// save goes on.
func TestPutSummaryAndReportMarkerWithLostResponse(t *testing.T) {
	store := withMemKV(t, 1<<20)
	sleeps := recordSleeps(t)
	stateKey := share.CLUSRegistryImageStateKey(testRegName, testImageID)

	memPutRev := kvPutRev
	lost := false
	kvPutRev = func(key string, value []byte, rev uint64) error {
		if key == stateKey && !lost {
			lost = true
			require.NoError(t, memPutRev(key, value, rev))
			return cluster.ErrPutCAS
		}
		return memPutRev(key, value, rev)
	}

	sum, report := testSummaryAndReport()
	require.NoError(t, clusterHelper{}.PutRegistryImageSummaryAndReport(testRegName, testImageID, "", sum, report))
	assert.Equal(t, "finished", summaryStatus(t, store[stateKey]))
	assert.Empty(t, *sleeps)
}

func TestPutSummaryAndReportFailures(t *testing.T) {
	dataKey := share.CLUSRegistryImageDataKey(testRegName, testImageID)
	stateKey := share.CLUSRegistryImageStateKey(testRegName, testImageID)
	oldReport := fakeGz(10)
	oldSum := []byte(`{"image_id":"img","status":"finished"}`)

	cases := []struct {
		name        string
		fail        func(t *testing.T)
		wantStatus  string
		wantOldRept bool
	}{
		{
			name:        "marker rejected",
			fail:        func(t *testing.T) { failSummaryWrites(t, stateKey, "scanning") },
			wantStatus:  "finished", // the old summary, untouched
			wantOldRept: true,
		},
		{
			name: "report rejected",
			fail: func(t *testing.T) {
				kvPutBinaryRev = func(string, []byte, uint64) error { return errors.New("down") }
			},
			wantStatus:  "scanning",
			wantOldRept: true,
		},
		{
			name:        "final summary rejected",
			fail:        func(t *testing.T) { failSummaryWrites(t, stateKey, "finished") },
			wantStatus:  "scanning",
			wantOldRept: false, // the new report is committed, but its summary is not Finished
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			store := withMemKV(t, 1<<20)
			recordSleeps(t)
			require.NoError(t, putReport(dataKey, oldReport))
			store[stateKey] = oldSum
			c.fail(t)

			sum, report := testSummaryAndReport()
			require.Error(t, clusterHelper{}.PutRegistryImageSummaryAndReport(testRegName, testImageID, "", sum, report))

			assert.Equal(t, c.wantStatus, summaryStatus(t, store[stateKey]))
			if c.wantOldRept {
				assert.Equal(t, oldReport, store[dataKey], "the previous report must be untouched")
			} else {
				assert.Equal(t, report.Repository, decodeStoredReport(t, dataKey).Repository)
			}
		})
	}
}

func TestDeleteSummaryAndReportKeepsSummaryWhenReportDeleteFails(t *testing.T) {
	store := withMemKV(t, 64)
	dataKey := share.CLUSRegistryImageDataKey(testRegName, testImageID)
	stateKey := share.CLUSRegistryImageStateKey(testRegName, testImageID)
	require.NoError(t, putReport(dataKey, fakeGz(500)))
	store[stateKey] = []byte(`{"status":"finished"}`)

	kvDeleteTree = func(prefix string) error { return errors.New("down") }

	require.Error(t, clusterHelper{}.DeleteRegistryImageSummaryAndReport(testRegName, testImageID, ""))
	assert.Contains(t, store, stateKey, "the summary must stay so cleanup selects the image again")
}

func TestDeleteSummaryAndReportDeletesBoth(t *testing.T) {
	store := withMemKV(t, 64)
	dataKey := share.CLUSRegistryImageDataKey(testRegName, testImageID)
	stateKey := share.CLUSRegistryImageStateKey(testRegName, testImageID)
	require.NoError(t, putReport(dataKey, fakeGz(500)))
	require.NoError(t, putReport(dataKey+"2", fakeGz(500)))
	store[stateKey] = []byte(`{"status":"finished"}`)

	require.NoError(t, clusterHelper{}.DeleteRegistryImageSummaryAndReport(testRegName, testImageID, ""))
	for _, k := range storeKeys(store) {
		assert.True(t, strings.HasPrefix(k, dataKey+"2"), "unexpected key left: %s", k)
	}
}

func TestRollbackRestoredReport(t *testing.T) {
	dataKey := share.CLUSRegistryImageDataKey(testRegName, testImageID)
	stateKey := share.CLUSRegistryImageStateKey(testRegName, testImageID)

	t.Run("summary committed despite the error", func(t *testing.T) {
		store := withMemKV(t, 64)
		require.NoError(t, putReport(dataKey, fakeGz(500)))
		store[stateKey] = []byte(`{"status":"finished"}`)

		rollbackRestoredReport(dataKey, stateKey)
		_, err := getReport(dataKey)
		assert.NoError(t, err, "a committed summary must keep its report")
	})
	t.Run("summary absent", func(t *testing.T) {
		store := withMemKV(t, 64)
		require.NoError(t, putReport(dataKey, fakeGz(500)))

		rollbackRestoredReport(dataKey, stateKey)
		assert.Empty(t, storeKeys(store))
	})
	t.Run("summary state unknown", func(t *testing.T) {
		withMemKV(t, 64)
		require.NoError(t, putReport(dataKey, fakeGz(500)))
		memGet := kvGet
		kvGet = func(key string) ([]byte, error) { return nil, errors.New("down") }

		rollbackRestoredReport(dataKey, stateKey)
		kvGet = memGet
		_, err := getReport(dataKey)
		assert.NoError(t, err, "keep the report when the summary state can't be read")
	})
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

// requireFinishedBesideOwnReport checks that a stored Finished summary sits
// beside the report of the same save.
func requireFinishedBesideOwnReport(t *testing.T, store map[string][]byte) {
	t.Helper()
	var sum share.CLUSRegistryImageSummary
	require.NoError(t, json.Unmarshal(store[share.CLUSRegistryImageStateKey(testRegName, testImageID)], &sum))
	if sum.Status != "finished" {
		return
	}
	report := decodeStoredReport(t, share.CLUSRegistryImageDataKey(testRegName, testImageID))
	require.Equal(t, sum.Author, report.Repository, "a Finished summary must sit beside its own report")
}

// kvWriters are the KV writes a save makes, so tests can intercept all of them.
type kvWriters struct {
	put, putBinary       func(string, []byte) error
	putRev, putBinaryRev func(string, []byte, uint64) error
}

func currentWriters() kvWriters {
	return kvWriters{put: kvPut, putBinary: kvPutBinary, putRev: kvPutRev, putBinaryRev: kvPutBinaryRev}
}

func (w kvWriters) install() {
	kvPut, kvPutBinary, kvPutRev, kvPutBinaryRev = w.put, w.putBinary, w.putRev, w.putBinaryRev
}

// interceptWrites installs writers that call before(n) ahead of the n-th write
// (0-based). before returns the error to report instead of writing, and
// whether the write still commits (a lost response).
func interceptWrites(mem kvWriters, before func(n int) (err error, commit bool)) *int {
	n := 0
	call := func(write func() error) error {
		err, commit := before(n)
		n++
		if err == nil {
			return write()
		}
		if commit {
			_ = write()
		}
		return err
	}
	kvWriters{
		put:       func(k string, v []byte) error { return call(func() error { return mem.put(k, v) }) },
		putBinary: func(k string, v []byte) error { return call(func() error { return mem.putBinary(k, v) }) },
		putRev:    func(k string, v []byte, r uint64) error { return call(func() error { return mem.putRev(k, v, r) }) },
		putBinaryRev: func(k string, v []byte, r uint64) error {
			return call(func() error { return mem.putBinaryRev(k, v, r) })
		},
	}.install()
	return &n
}

// A save can fail at any write, once or for good, or lose the response of a
// write that committed. None of these may leave a Finished summary beside a
// report it doesn't describe.
func TestReportSaveFaultsNeverLeaveFinishedBesideAnotherReport(t *testing.T) {
	type fault struct {
		name  string
		hit   func(n, k int) bool
		err   error
		lands bool
	}
	faults := []fault{
		{name: "fails once", hit: func(n, k int) bool { return n == k }, err: errors.New("down")},
		{name: "fails from then on", hit: func(n, k int) bool { return n >= k }, err: errors.New("down")},
		{name: "response lost", hit: func(n, k int) bool { return n == k }, err: cluster.ErrPutCAS, lands: true},
	}
	for _, large := range []bool{false, true} {
		for _, f := range faults {
			for k := 0; ; k++ {
				writes := 0
				t.Run(fmt.Sprintf("large=%v/%s/write %d", large, f.name, k), func(t *testing.T) {
					store := withMemKV(t, 1024)
					recordSleeps(t)
					oldSum, oldReport := taggedPair("old", large)
					require.NoError(t, clusterHelper{}.PutRegistryImageSummaryAndReport(testRegName, testImageID, "", oldSum, oldReport))

					n := interceptWrites(currentWriters(), func(n int) (error, bool) {
						if f.hit(n, k) {
							return f.err, f.lands
						}
						return nil, false
					})
					sum, report := taggedPair("new", large)
					_ = clusterHelper{}.PutRegistryImageSummaryAndReport(testRegName, testImageID, "", sum, report)
					writes = *n

					requireFinishedBesideOwnReport(t, store)
				})
				if k >= writes {
					break
				}
			}
		}
	}
}

// A save that lost the repo scan lock can pause at any point while the save
// that took the lock runs to the end. The lock holder's save must succeed, and
// no Finished summary may be left beside the other save's report.
func TestReportSaveInterleavedWithLockHolder(t *testing.T) {
	for _, large := range []bool{false, true} {
		for _, after := range []bool{false, true} {
			for k := 0; ; k++ {
				writes := 0
				t.Run(fmt.Sprintf("large=%v/after=%v/write %d", large, after, k), func(t *testing.T) {
					store := withMemKV(t, 1024)
					recordSleeps(t)
					oldSum, oldReport := taggedPair("old", large)
					require.NoError(t, clusterHelper{}.PutRegistryImageSummaryAndReport(testRegName, testImageID, "", oldSum, oldReport))

					mem := currentWriters()
					var holderErr error
					holderRan := false
					runHolder := func() {
						holderRan = true
						hooked := currentWriters()
						mem.install()
						sum, report := taggedPair("holder", large)
						holderErr = clusterHelper{}.PutRegistryImageSummaryAndReport(testRegName, testImageID, "", sum, report)
						hooked.install()
					}
					// Run the lock holder's whole save before (or after) the k-th write of the paused save.
					n := interceptWrites(mem, func(n int) (error, bool) {
						if n == k && !after {
							runHolder()
						}
						return nil, false
					})
					if after {
						inner := currentWriters()
						count := 0
						wrap := func(write func() error) error {
							err := write()
							if count == k {
								runHolder()
							}
							count++
							return err
						}
						kvWriters{
							put:       func(key string, v []byte) error { return wrap(func() error { return inner.put(key, v) }) },
							putBinary: func(key string, v []byte) error { return wrap(func() error { return inner.putBinary(key, v) }) },
							putRev: func(key string, v []byte, r uint64) error {
								return wrap(func() error { return inner.putRev(key, v, r) })
							},
							putBinaryRev: func(key string, v []byte, r uint64) error {
								return wrap(func() error { return inner.putBinaryRev(key, v, r) })
							},
						}.install()
					}

					sum, report := taggedPair("paused", large)
					pausedErr := clusterHelper{}.PutRegistryImageSummaryAndReport(testRegName, testImageID, "", sum, report)
					writes = *n
					if !holderRan {
						return
					}

					require.NoError(t, holderErr, "the lock holder's save must succeed")
					if pausedErr != nil {
						assert.ErrorIs(t, pausedErr, ErrScanReportSuperseded)
					}
					requireFinishedBesideOwnReport(t, store)
				})
				if k >= writes {
					break
				}
			}
		}
	}
}
