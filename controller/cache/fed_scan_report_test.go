package cache

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/neuvector/neuvector/controller/api"
	"github.com/neuvector/neuvector/controller/kv"
	"github.com/neuvector/neuvector/share"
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
