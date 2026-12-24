package cache

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/neuvector/neuvector/controller/api"
	"github.com/neuvector/neuvector/controller/kv"
	"github.com/neuvector/neuvector/share"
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
	require.NoError(t, mockCluster.PutRegistryImageSummaryAndReport(reg, "good", "",
		&share.CLUSRegistryImageSummary{ImageID: "good", Status: api.ScanStatusFinished}, &share.CLUSScanReport{}, nil))
	hashes["good"] = "h"

	origHash := fedScanResultHash
	fedScanResultHash = map[string]map[string]string{reg: hashes}
	defer func() { fedScanResultHash = origHash }()

	resp, _ := cacher.GetFedScanResult(0, map[string]map[string]string{}, nil, nil, utils.NewSet(reg))
	require.Contains(t, resp.ScanResultData.UpdatedScanResults[reg], "good",
		"unreadable reports must not use up the per-poll quota")
}
