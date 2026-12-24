package kv

import (
	"bytes"
	"crypto/rand"
	"encoding/gob"
	"encoding/json"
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

// withMemKV installs an in-memory KV backing the report helpers and restores the
// real cluster primitives (and KVValueSizeMax) when the test ends. It returns the
// backing map so tests can inspect stored keys. Like Consul, GetStoreKeys and
// DeleteTree match keys by raw string prefix, and PutBinaryRev is a
// check-and-set on the key's modify index (0 = key absent).
func withMemKV(t *testing.T, sizeMax int) map[string][]byte {
	t.Helper()
	store := make(map[string][]byte)
	revs := make(map[string]uint64)
	var index uint64

	origPutBinary, origPut, origGet := kvPutBinary, kvPut, kvGet
	origGetRev, origPutBinaryRev, origPutRev := kvGetRev, kvPutBinaryRev, kvPutRev
	origGetStoreKeys, origDelete, origDeleteTree := kvGetStoreKeys, kvDelete, kvDeleteTree
	origMax := cluster.KVValueSizeMax
	origNow := reportNow
	origSleep := reportSleep
	reportSleep = func(time.Duration) {}
	t.Cleanup(func() {
		reportSleep = origSleep
		kvPutBinary, kvPut, kvGet = origPutBinary, origPut, origGet
		kvGetRev, kvPutBinaryRev, kvPutRev = origGetRev, origPutBinaryRev, origPutRev
		kvGetStoreKeys, kvDelete, kvDeleteTree = origGetStoreKeys, origDelete, origDeleteTree
		cluster.KVValueSizeMax = origMax
		reportNow = origNow
	})

	cluster.KVValueSizeMax = sizeMax
	putFn := func(key string, value []byte) error {
		if len(value) >= cluster.KVValueSizeMax {
			return fmt.Errorf("size too big: %d >= %d", len(value), cluster.KVValueSizeMax)
		}
		cp := make([]byte, len(value))
		copy(cp, value)
		store[key] = cp
		index++
		revs[key] = index
		return nil
	}
	kvPutBinary = putFn
	kvPut = putFn
	kvGet = func(key string) ([]byte, error) {
		if v, ok := store[key]; ok {
			return v, nil
		}
		return nil, cluster.ErrKeyNotFound
	}
	kvGetRev = func(key string) ([]byte, uint64, error) {
		if v, ok := store[key]; ok {
			return v, revs[key], nil
		}
		return nil, 0, cluster.ErrKeyNotFound
	}
	kvPutBinaryRev = func(key string, value []byte, rev uint64) error {
		if revs[key] != rev {
			return cluster.ErrPutCAS
		}
		return putFn(key, value)
	}
	kvPutRev = kvPutBinaryRev
	kvGetStoreKeys = func(prefix string) ([]string, error) {
		keys := []string{}
		for k := range store {
			if strings.HasPrefix(k, prefix) {
				keys = append(keys, k)
			}
		}
		if len(keys) == 0 {
			return nil, cluster.ErrEmptyStore
		}
		return keys, nil
	}
	kvDelete = func(key string) error {
		delete(store, key)
		delete(revs, key)
		return nil
	}
	kvDeleteTree = func(prefix string) error {
		for k := range store {
			if strings.HasPrefix(k, prefix) {
				delete(store, k)
				delete(revs, k)
			}
		}
		return nil
	}
	return store
}

func storeKeys(store map[string][]byte) []string {
	keys := make([]string, 0, len(store))
	for k := range store {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// gzBlob returns the gzip of n random (incompressible) bytes, so its size is
// predictable (>= n) regardless of compression — real reports are gzip and the
// helper branches on the gzip magic header.
func gzBlob(t *testing.T, n int) []byte {
	t.Helper()
	raw := make([]byte, n)
	_, err := rand.Read(raw)
	require.NoError(t, err)
	gz := utils.GzipBytes(raw)
	require.True(t, isGzip(gz), "GzipBytes output must start with the gzip magic")
	return gz
}

const testDataKey = "scan/data/image/reg/img"

func TestPutGetReport(t *testing.T) {
	cases := []struct {
		name        string
		sizeMax     int
		blobLen     int
		wantChunked bool
	}{
		{name: "single value", sizeMax: 1 << 20, blobLen: 100, wantChunked: false},
		{name: "chunked manifest", sizeMax: 64, blobLen: 2000, wantChunked: true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			store := withMemKV(t, c.sizeMax)
			blob := gzBlob(t, c.blobLen)
			require.NoError(t, putReport(testDataKey, blob))

			base := store[testDataKey]
			require.NotNil(t, base, "base key must exist")
			if c.wantChunked {
				assert.False(t, isGzip(base), "base should be a manifest, not gzip")
				assert.Greater(t, len(store), 1, "expected manifest + chunk keys")
			} else {
				assert.True(t, isGzip(base), "base should hold the raw gzip blob")
				assert.Equal(t, []string{testDataKey}, storeKeys(store), "single value: only the base key")
			}

			got, err := getReport(testDataKey)
			require.NoError(t, err)
			assert.Equal(t, blob, got, "round-trip blob")
		})
	}
}

func TestPutReportGrowAndShrink(t *testing.T) {
	store := withMemKV(t, 64)
	small := gzBlob(t, 5)    // gzips below 64 -> single value
	large := gzBlob(t, 2000) // exceeds 64 -> chunked

	// small -> large: base flips to a manifest.
	require.NoError(t, putReport(testDataKey, small))
	require.NoError(t, putReport(testDataKey, large))
	got, err := getReport(testDataKey)
	require.NoError(t, err)
	assert.Equal(t, large, got)
	assert.False(t, isGzip(store[testDataKey]))

	// large -> small: base flips back to a single value, generation chunks GC'd.
	require.NoError(t, putReport(testDataKey, small))
	assert.Equal(t, []string{testDataKey}, storeKeys(store), "stale generation chunks must be removed")
	got, err = getReport(testDataKey)
	require.NoError(t, err)
	assert.Equal(t, small, got)
}

// TestPutReportLargeToLarge verifies a second chunked generation GCs the first
// generation's chunks (the common steady-state re-scan path).
func TestPutReportLargeToLarge(t *testing.T) {
	store := withMemKV(t, 64)
	require.NoError(t, putReport(testDataKey, gzBlob(t, 2000)))
	large2 := gzBlob(t, 2500)
	require.NoError(t, putReport(testDataKey, large2))

	got, err := getReport(testDataKey)
	require.NoError(t, err)
	assert.Equal(t, large2, got)

	// Every non-base key must belong to the currently committed generation.
	var man reportManifest
	require.NoError(t, json.Unmarshal(store[testDataKey], &man))
	genPrefix := fmt.Sprintf("%s/%s/", testDataKey, man.Gen)
	for _, k := range storeKeys(store) {
		if k == testDataKey {
			continue
		}
		assert.Truef(t, strings.HasPrefix(k, genPrefix), "stale key from an old generation not GC'd: %s", k)
	}
}

// TestPutReportGCErrorDoesNotFailCommit verifies that a best-effort GC failure
// after the atomic commit does not fail the write and does not corrupt the report.
func TestPutReportGCErrorDoesNotFailCommit(t *testing.T) {
	withMemKV(t, 64)
	// Commit a first generation so there is stale content for the next write to GC.
	require.NoError(t, putReport(testDataKey, gzBlob(t, 2000)))

	// Make cleanup deletes fail; the next write still commits a new generation.
	kvDeleteTree = func(string) error { return fmt.Errorf("transient kv error") }

	large2 := gzBlob(t, 2500)
	require.NoError(t, putReport(testDataKey, large2), "GC error must not fail an already-committed write")

	got, err := getReport(testDataKey)
	require.NoError(t, err)
	assert.Equal(t, large2, got)
}

// TestGetReportAtomicCommit proves that if new-generation chunks exist but the
// manifest has not been flipped, readers still get the previously committed report
// (never a partial/corrupt one).
func TestGetReportAtomicCommit(t *testing.T) {
	withMemKV(t, 64)
	reportA := gzBlob(t, 2000)
	require.NoError(t, putReport(testDataKey, reportA))

	// Simulate an in-progress write of a new generation whose manifest has NOT been
	// committed (base key untouched).
	reportB := gzBlob(t, 2000)
	_, err := writeReportChunks(testDataKey, "pendinggen", reportB)
	require.NoError(t, err)

	got, err := getReport(testDataKey)
	require.NoError(t, err)
	assert.Equal(t, reportA, got, "reader must see the committed generation, not the in-progress one")
}

func TestDeleteReport(t *testing.T) {
	store := withMemKV(t, 64)
	require.NoError(t, putReport(testDataKey, gzBlob(t, 2000)))
	require.NotEmpty(t, storeKeys(store))

	require.NoError(t, deleteReport(testDataKey))
	assert.Empty(t, storeKeys(store), "delete must remove base + all chunks")
	got, err := getReport(testDataKey)
	require.Error(t, err)
	assert.Nil(t, got)
}

func TestGetReportLegacyLayouts(t *testing.T) {
	t.Run("single value", func(t *testing.T) {
		store := withMemKV(t, 1<<20)
		blob := gzBlob(t, 200)
		store[testDataKey] = blob // written by old code as one gzip value
		got, err := getReport(testDataKey)
		require.NoError(t, err)
		assert.Equal(t, blob, got)
	})
}

// TestScanReportRoundTrip exercises the real data path: gob-encode + gzip a report,
// store it (forced to chunk), read it back, gunzip + gob-decode, and compare.
func TestScanReportRoundTrip(t *testing.T) {
	withMemKV(t, 4096)

	report := &share.CLUSScanReport{Registry: "reg", Repository: "repo", Tag: "tag"}
	for i := 0; i < 5000; i++ {
		report.Vuls = append(report.Vuls, &share.ScanVulnerability{
			Name:        fmt.Sprintf("CVE-2026-%05d", i),
			Severity:    "High",
			PackageName: fmt.Sprintf("pkg-%d", i),
			Description: "a reasonably long vulnerability description to inflate size",
		})
	}

	var buf bytes.Buffer
	require.NoError(t, gob.NewEncoder(&buf).Encode(report))
	gz := utils.GzipBytes(buf.Bytes())
	require.Greater(t, len(gz), cluster.KVValueSizeMax, "report must exceed the KV limit to exercise chunking")

	require.NoError(t, putReport(testDataKey, gz))

	combined, err := getReport(testDataKey)
	require.NoError(t, err)
	uzb := utils.GunzipBytes(combined)
	require.NotNil(t, uzb)
	var got share.CLUSScanReport
	require.NoError(t, gob.NewDecoder(bytes.NewBuffer(uzb)).Decode(&got))

	require.Len(t, got.Vuls, len(report.Vuls))
	assert.Equal(t, report.Vuls[0].Name, got.Vuls[0].Name)
	assert.Equal(t, report.Vuls[len(report.Vuls)-1].Name, got.Vuls[len(got.Vuls)-1].Name)
}

// fakeGz returns n bytes that start with the gzip magic, so putReport treats
// them as a report blob of exactly n bytes.
func fakeGz(n int) []byte {
	b := bytes.Repeat([]byte{0x01}, n)
	b[0], b[1] = 0x1f, 0x8b
	return b
}

// genAt returns a generation name created at reportNow()+offset.
func genAt(offset time.Duration) string {
	return fmt.Sprintf("%d-%s", reportNow().Add(offset).Unix(), "00000000deadbeef")
}

func committedGen(t *testing.T, store map[string][]byte, key string) string {
	t.Helper()
	var man reportManifest
	require.NoError(t, json.Unmarshal(store[key], &man))
	require.NotEmpty(t, man.Gen)
	return man.Gen
}

func TestReportGenTime(t *testing.T) {
	gen, err := newReportGen()
	require.NoError(t, err)
	ts, ok := reportGenTime(gen)
	require.True(t, ok)
	assert.WithinDuration(t, reportNow(), ts, 2*time.Second)

	_, ok = reportGenTime("pendinggen")
	assert.False(t, ok, "a generation without a timestamp has no time")
}

func TestPutReportSizeBoundary(t *testing.T) {
	store := withMemKV(t, 64)

	below := fakeGz(63)
	require.NoError(t, putReport(testDataKey, below))
	assert.Equal(t, []string{testDataKey}, storeKeys(store))
	assert.Equal(t, below, store[testDataKey])

	at := fakeGz(64)
	require.NoError(t, putReport(testDataKey, at))
	assert.False(t, isGzip(store[testDataKey]), "a report at the limit must be chunked")
	got, err := getReport(testDataKey)
	require.NoError(t, err)
	assert.Equal(t, at, got)
}

func TestPutReportKeepsRecentUnreferencedChunks(t *testing.T) {
	store := withMemKV(t, 64)
	inFlight := fmt.Sprintf("%s/%s/0", testDataKey, genAt(-5*time.Minute))
	store[inFlight] = []byte("chunk of another save still writing")

	require.NoError(t, putReport(testDataKey, gzBlob(t, 2000)))
	assert.Contains(t, store, inFlight, "chunks younger than reportOrphanAge may belong to another save")
}

func TestPutReportDeletesOldOrphans(t *testing.T) {
	store := withMemKV(t, 64)
	orphan := fmt.Sprintf("%s/%s/0", testDataKey, genAt(-2*time.Hour))
	store[orphan] = []byte("leftover from a failed save")

	require.NoError(t, putReport(testDataKey, gzBlob(t, 2000)))
	assert.NotContains(t, store, orphan)
}

func TestGCKeepsCurrentPointerGen(t *testing.T) {
	store := withMemKV(t, 64)
	// Another save committed generation B after ours; B is also old and was our
	// previous generation, so only the re-read of the pointer protects it.
	b := genAt(-2 * time.Hour)
	ptr, err := json.Marshal(reportManifest{Gen: b, Chunks: 1})
	require.NoError(t, err)
	store[testDataKey] = ptr
	chunk := fmt.Sprintf("%s/%s/0", testDataKey, b)
	store[chunk] = []byte("live chunk")

	require.NoError(t, gcReportChildren(testDataKey, "A", b))
	assert.Contains(t, store, chunk)
}

func TestPutReportChunkWriteFailureCleansOwnChunks(t *testing.T) {
	store := withMemKV(t, 64)
	reportA := gzBlob(t, 2000)
	require.NoError(t, putReport(testDataKey, reportA))
	genA := committedGen(t, store, testDataKey)

	orig := kvPutBinary
	calls := 0
	kvPutBinary = func(key string, value []byte) error {
		calls++
		if calls == 2 {
			return fmt.Errorf("transient kv error")
		}
		return orig(key, value)
	}
	require.Error(t, putReport(testDataKey, gzBlob(t, 2000)))

	got, err := getReport(testDataKey)
	require.NoError(t, err)
	assert.Equal(t, reportA, got, "the previous report must stay readable")
	for _, k := range storeKeys(store) {
		if k != testDataKey {
			assert.Truef(t, strings.HasPrefix(k, testDataKey+"/"+genA+"/"), "chunk of the failed save left behind: %s", k)
		}
	}
}

func TestPutReportPointerFailureKeepsChunks(t *testing.T) {
	store := withMemKV(t, 64)
	require.NoError(t, putReport(testDataKey, gzBlob(t, 2000)))
	genA := committedGen(t, store, testDataKey)
	before := store[testDataKey]

	kvPutBinaryRev = func(string, []byte, uint64) error { return fmt.Errorf("unknown outcome") }
	require.Error(t, putReport(testDataKey, gzBlob(t, 2000)))

	assert.Equal(t, before, store[testDataKey])
	others := 0
	for _, k := range storeKeys(store) {
		if k != testDataKey && !strings.HasPrefix(k, testDataKey+"/"+genA+"/") {
			others++
		}
	}
	assert.Positive(t, others, "chunks must be kept: the pointer write may have succeeded")
}

// A put whose response is lost is retried with the same bytes. If the writer
// lost the repo scan lock meanwhile, another save may already have replaced the
// report and deleted this put's generation. The retry must not republish it.
func TestPutReportDelayedRetryIsFenced(t *testing.T) {
	cases := []struct {
		name string
		blob func(t *testing.T) []byte
	}{
		{name: "pointer", blob: func(t *testing.T) []byte { return gzBlob(t, 2000) }},
		{name: "single value", blob: func(*testing.T) []byte { return fakeGz(10) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			withMemKV(t, 64)
			require.NoError(t, putReport(testDataKey, gzBlob(t, 2000)))

			memPutRev := kvPutBinaryRev
			var reportB []byte
			hooked := false
			kvPutBinaryRev = func(key string, value []byte, rev uint64) error {
				if key != testDataKey || hooked {
					return memPutRev(key, value, rev)
				}
				hooked = true
				// A's write commits, but its response is lost.
				require.NoError(t, memPutRev(key, value, rev))
				// B saves the same image and deletes A's generation as the one it replaced.
				reportB = gzBlob(t, 2000)
				require.NoError(t, putReport(testDataKey, reportB))
				// A's put retries with the same bytes and revision.
				return memPutRev(key, value, rev)
			}

			assert.ErrorIs(t, putReport(testDataKey, c.blob(t)), cluster.ErrPutCAS)
			got, err := getReport(testDataKey)
			require.NoError(t, err, "the committed report must stay readable")
			assert.Equal(t, reportB, got)
		})
	}
}

func TestPutReportFailsWhenPointerUnreadable(t *testing.T) {
	store := withMemKV(t, 64)
	reportA := gzBlob(t, 2000)
	require.NoError(t, putReport(testDataKey, reportA))
	before := storeKeys(store)

	kvGetRev = func(string) ([]byte, uint64, error) { return nil, 0, fmt.Errorf("down") }
	require.Error(t, putReport(testDataKey, gzBlob(t, 2000)))
	assert.Equal(t, before, storeKeys(store), "nothing is written without a revision to check against")
}

func TestGCKeepsChunksWhenPointerUnreadable(t *testing.T) {
	store := withMemKV(t, 64)
	live := genAt(-2 * time.Hour)
	ptr, err := json.Marshal(reportManifest{Gen: live, Chunks: 1})
	require.NoError(t, err)
	store[testDataKey] = ptr
	chunk := fmt.Sprintf("%s/%s/0", testDataKey, live)
	store[chunk] = []byte("live chunk")

	kvGetRev = func(string) ([]byte, uint64, error) { return nil, 0, fmt.Errorf("down") }
	require.Error(t, gcReportChildren(testDataKey, "A", ""))
	assert.Contains(t, store, chunk, "cleanup must not guess which generation is live")
}

func TestGetReportMissingChunk(t *testing.T) {
	store := withMemKV(t, 64)
	require.NoError(t, putReport(testDataKey, gzBlob(t, 2000)))
	delete(store, fmt.Sprintf("%s/%s/1", testDataKey, committedGen(t, store, testDataKey)))

	got, err := getReport(testDataKey)
	require.Error(t, err)
	assert.Nil(t, got)
}

// A reader can read the pointer just before another save replaces the report
// and deletes the old chunks. It must return the new report, not an error.
func TestGetReportRetriesWhenReplacedMidRead(t *testing.T) {
	withMemKV(t, 64)
	sleeps := recordSleeps(t)
	require.NoError(t, putReport(testDataKey, gzBlob(t, 2000)))
	replacement := gzBlob(t, 2000)

	memGet := kvGet
	replaced := false
	kvGet = func(key string) ([]byte, error) {
		if !replaced && strings.HasPrefix(key, testDataKey+"/") {
			replaced = true
			require.NoError(t, putReport(testDataKey, replacement))
		}
		return memGet(key)
	}

	got, err := getReport(testDataKey)
	require.NoError(t, err)
	assert.Equal(t, replacement, got)
	assert.Len(t, *sleeps, 1)
}

// A missing report is not a read failure: it is returned at once.
func TestGetReportMissingIsNotRetried(t *testing.T) {
	withMemKV(t, 64)
	sleeps := recordSleeps(t)

	_, err := getReport(testDataKey)
	assert.ErrorIs(t, err, cluster.ErrKeyNotFound)
	assert.Empty(t, *sleeps)
}

func TestGetReportBadPointer(t *testing.T) {
	store := withMemKV(t, 64)
	store[testDataKey] = []byte(`{"g":"","n":0}`)

	got, err := getReport(testDataKey)
	require.Error(t, err)
	assert.Nil(t, got)
}

func TestDeleteReportPrefixSafe(t *testing.T) {
	store := withMemKV(t, 64)
	other := testDataKey + "2"
	require.NoError(t, putReport(testDataKey, gzBlob(t, 2000)))
	otherReport := gzBlob(t, 2000)
	require.NoError(t, putReport(other, otherReport))

	require.NoError(t, deleteReport(testDataKey))
	for _, k := range storeKeys(store) {
		assert.Truef(t, strings.HasPrefix(k, other), "key of the deleted report left behind: %s", k)
	}
	got, err := getReport(other)
	require.NoError(t, err)
	assert.Equal(t, otherReport, got)
}

func TestPutReportPrefixSafeGC(t *testing.T) {
	store := withMemKV(t, 64)
	other := testDataKey + "2"
	otherReport := gzBlob(t, 2000)
	require.NoError(t, putReport(other, otherReport))
	otherKeys := len(storeKeys(store))

	// Make the other report's generation look old enough to be an orphan.
	now := reportNow()
	reportNow = func() time.Time { return now.Add(2 * time.Hour) }
	require.NoError(t, putReport(testDataKey, fakeGz(10)))

	assert.Len(t, storeKeys(store), otherKeys+1)
	got, err := getReport(other)
	require.NoError(t, err)
	assert.Equal(t, otherReport, got)
}

func TestPointerIsNotGzip(t *testing.T) {
	store := withMemKV(t, 64)
	require.NoError(t, putReport(testDataKey, gzBlob(t, 2000)))
	assert.False(t, isGzip(store[testDataKey]))
	assert.Nil(t, utils.GunzipBytes(store[testDataKey]), "an old controller must treat the pointer as no report")
}
