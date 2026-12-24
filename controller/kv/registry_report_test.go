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

	memPut := kvPut
	calls := 0
	kvPut = func(key string, value []byte) error {
		calls++
		if calls == 1 {
			return errors.New("transient")
		}
		return memPut(key, value)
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
	kvPut = func(key string, value []byte) error {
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

	memPutBinary, memPut, memPutRev := kvPutBinary, kvPut, kvPutBinaryRev
	var order []string
	kvPutBinary = func(key string, value []byte) error {
		order = append(order, key)
		return memPutBinary(key, value)
	}
	kvPutBinaryRev = func(key string, value []byte, rev uint64) error {
		order = append(order, key)
		return memPutRev(key, value, rev)
	}
	kvPut = func(key string, value []byte) error {
		order = append(order, key)
		return memPut(key, value)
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
	memPut, memPutBinary, memPutBinaryRev := kvPut, kvPutBinary, kvPutBinaryRev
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
	kvPut = func(key string, value []byte) error { record(key, value); return memPut(key, value) }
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
	memPut := kvPut
	kvPut = func(key string, value []byte) error {
		if key == stateKey && summaryStatus(t, value) == status {
			return errors.New("down")
		}
		return memPut(key, value)
	}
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
