package cache

import (
	"encoding/json"
	"fmt"
	"maps"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/neuvector/neuvector/controller/api"
	"github.com/neuvector/neuvector/controller/kv"
	"github.com/neuvector/neuvector/share"
	"github.com/neuvector/neuvector/share/cluster"
	"github.com/neuvector/neuvector/share/utils"
)

func TestFedScanReportSkipsMissingReport(t *testing.T) {
	preTest()
	defer postTest()

	var mockCluster kv.MockCluster
	mockCluster.Init(nil, nil)
	clusHelper = &mockCluster
	require.NoError(t, mockCluster.PutRegistryImageSummary("fed.reg", "img1",
		&share.CLUSRegistryImageSummary{ImageID: "img1", Status: api.ScanStatusFinished}))

	results := make(map[string]*api.RESTFedImageScanResult)
	collectUpdatedScanResult("fed.reg", "img1", "hash1", results)
	require.Empty(t, results, "a finished summary without a readable report must not be sent")
}

func TestFedScanResultQuotaSkipsUnreadableReports(t *testing.T) {
	preTest()
	defer postTest()

	var mockCluster kv.MockCluster
	mockCluster.Init(nil, nil)
	clusHelper = &mockCluster

	const reg = "fed.reg"
	hashes := make(map[string]string)
	for i := 0; i < 50; i++ {
		id := fmt.Sprintf("unreadable%d", i)
		require.NoError(t, mockCluster.PutRegistryImageSummary(reg, id, &share.CLUSRegistryImageSummary{ImageID: id, Status: api.ScanStatusFinished}))
		hashes[id] = "h"
	}
	good := &share.CLUSRegistryImageSummary{ImageID: "good", Status: api.ScanStatusFinished}
	require.NoError(t, mockCluster.PutRegistryImageSummaryAndReport(reg, "good", "", good, &share.CLUSScanReport{}, nil))
	value, err := json.Marshal(good)
	require.NoError(t, err)
	hashes["good"] = scanResultHash(value, &share.CLUSScanReport{})

	origHash := fedScanResultHash
	fedScanResultHash = map[string]map[string]string{reg: hashes}
	defer func() { fedScanResultHash = origHash }()

	known := maps.Clone(hashes)
	known["unreadable1"], known["good"] = "old", "old"
	for _, tc := range []struct {
		name string
		hash map[string]map[string]string
	}{
		{name: "new registry"},
		{name: "new images", hash: map[string]map[string]string{reg: {}}},
		{name: "updated images", hash: map[string]map[string]string{reg: known}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, _ := cacher.GetFedScanResult(0, tc.hash, nil, nil, utils.NewSet(reg))
			require.Contains(t, resp.ScanResultData.UpdatedScanResults[reg], "good",
				"unreadable reports must not use up the per-poll quota")
			require.True(t, resp.IncompleteScanResult, "a skipped report must leave the poll incomplete")
			require.False(t, resp.HasMoreScanResult, "a skipped report must not throttle the poll")
		})
	}
}

// setupFedScanMaster makes this a master cluster with a mock KV and an empty
// federation hash cache.
func setupFedScanMaster(t *testing.T) *kv.MockCluster {
	t.Helper()
	preTest()
	t.Cleanup(postTest)
	var m kv.MockCluster
	m.Init(nil, nil)
	clusHelper = &m
	cctx.ScanLog = cctx.MutexLog
	origRole, origHash := fedMembershipCache.FedRole, fedScanResultHash
	fedMembershipCache.FedRole = api.FedRoleMaster
	fedScanResultHash = make(map[string]map[string]string)
	t.Cleanup(func() { fedMembershipCache.FedRole, fedScanResultHash = origRole, origHash })
	return &m
}

// taggedSummary returns a Finished summary of fed.reg/img1 tagged tag, and its stored form.
func taggedSummary(t *testing.T, tag string) (*share.CLUSRegistryImageSummary, []byte) {
	t.Helper()
	sum := &share.CLUSRegistryImageSummary{ImageID: "img1", Status: api.ScanStatusFinished, Author: tag}
	value, err := json.Marshal(sum)
	require.NoError(t, err)
	return sum, value
}

// storeTaggedPair stores a summary and report of fed.reg/img1 that both carry tag.
func storeTaggedPair(t *testing.T, m *kv.MockCluster, tag string) ([]byte, *share.CLUSScanReport) {
	t.Helper()
	sum, value := taggedSummary(t, tag)
	report := &share.CLUSScanReport{ScanResult: share.ScanResult{Repository: tag}}
	require.NoError(t, m.PutRegistryImageSummaryAndReport("fed.reg", "img1", "", sum, report, nil))
	return value, report
}

// The watcher reads the report after the event's summary. If a newer pair is
// stored by then, the event must not be hashed with the newer report.
func TestFedScanWatcherHashesStoredPair(t *testing.T) {
	key := share.CLUSRegistryImageStateKey("fed.reg", "img1")
	t.Run("stored", func(t *testing.T) {
		m := setupFedScanMaster(t)
		valueA, reportA := storeTaggedPair(t, m, "A")
		registryImageStateHandler(cluster.ClusterNotifyModify, key, valueA)
		require.Equal(t, scanResultHash(valueA, reportA), fedScanResultHash["fed.reg"]["img1"])
	})
	t.Run("superseded", func(t *testing.T) {
		m := setupFedScanMaster(t)
		_, valueA := taggedSummary(t, "A")
		storeTaggedPair(t, m, "B")
		registryImageStateHandler(cluster.ClusterNotifyModify, key, valueA)
		require.Empty(t, fedScanResultHash["fed.reg"]["img1"])
	})
}

// The master sends an image's stored pair with the hash the watcher cached. A
// hash cached for an older pair must not label a newer one.
func TestFedScanResultSendsPairOfItsHash(t *testing.T) {
	m := setupFedScanMaster(t)
	_, valueA := taggedSummary(t, "A")
	valueB, reportB := storeTaggedPair(t, m, "B")

	results := make(map[string]*api.RESTFedImageScanResult)
	require.False(t, collectUpdatedScanResult("fed.reg", "img1", scanResultHash(valueA, reportB), results))
	require.Empty(t, results)

	hashB := scanResultHash(valueB, reportB)
	require.True(t, collectUpdatedScanResult("fed.reg", "img1", hashB, results))
	require.Equal(t, hashB, results["img1"].Hash)
	require.Equal(t, "B", results["img1"].Summary.Author)
	require.Equal(t, "B", results["img1"].Report.Repository)
}

// Managed clusters keep the hashes they received; a stored pair must keep its
// hash. The value was computed with the hash code at 9a1fa817.
func TestScanResultHashUnchanged(t *testing.T) {
	report := &share.CLUSScanReport{ScanResult: share.ScanResult{Registry: "fed.reg", Repository: "repo",
		Vuls:          []*share.ScanVulnerability{{Name: "CVE-2026-0001"}},
		SignatureInfo: &share.ScanSignatureInfo{Verifiers: []string{"b", "a"}, VerificationTimestamp: "t", VerificationError: 5}}}

	got := scanResultHash([]byte(`{"image_id":"img1","status":"finished"}`), report)
	require.Equal(t, "583ffc76cd2ffc33574cc0789ec9ec3b9d7cdfe175a40bd19a8d8454eac14ca3", got)
	require.Equal(t, &share.ScanSignatureInfo{Verifiers: []string{"b", "a"}, VerificationTimestamp: "t", VerificationError: 5},
		report.SignatureInfo, "the report sent with the hash must not be changed")
}
