package kv

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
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

	memPutBinary, memPut := kvPutBinary, kvPut
	var order []string
	kvPutBinary = func(key string, value []byte) error {
		order = append(order, key)
		return memPutBinary(key, value)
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
