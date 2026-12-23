package rest

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/neuvector/neuvector/controller/api"
	"github.com/neuvector/neuvector/controller/kv"
	"github.com/neuvector/neuvector/share"
)

func fedScanResp(results map[string]*api.RESTFedImageScanResult) *api.RESTPollFedScanDataResp {
	return &api.RESTPollFedScanDataResp{
		ScanResultData: api.RESTFedScanResultData{
			UpdatedScanResults: map[string]map[string]*api.RESTFedImageScanResult{"fed.reg": results},
		},
	}
}

func TestFedScanReportSkipsNilResults(t *testing.T) {
	preTest()
	defer postTest()

	var mockCluster kv.MockCluster
	mockCluster.Init(nil, nil)
	clusHelper = &mockCluster

	sum := &share.CLUSRegistryImageSummary{Status: api.ScanStatusFinished}
	rpt := &share.CLUSScanReport{}
	hashes := make(map[string]map[string]string)
	updated, _, _ := workFedScanData(hashes, fedScanResp(map[string]*api.RESTFedImageScanResult{
		"nil-result":  nil,
		"nil-report":  {Hash: "h1", Summary: sum},
		"nil-summary": {Hash: "h2", Report: rpt},
	}))

	require.Zero(t, updated)
	require.Empty(t, hashes["fed.reg"])
	require.Empty(t, mockCluster.ScanSums)
}

func TestFedScanReportFailedWriteKeepsHashUnset(t *testing.T) {
	preTest()
	defer postTest()

	var mockCluster kv.MockCluster
	mockCluster.Init(nil, nil)
	mockCluster.PutRegistryReportErr = errors.New("report too large")
	clusHelper = &mockCluster

	hashes := make(map[string]map[string]string)
	updated, _, _ := workFedScanData(hashes, fedScanResp(map[string]*api.RESTFedImageScanResult{
		"img1": {Hash: "h1", Summary: &share.CLUSRegistryImageSummary{}, Report: &share.CLUSScanReport{}},
	}))

	require.Zero(t, updated)
	require.Empty(t, hashes["fed.reg"])
}

type failingRepoStore struct {
	mockScan
}

func (m *failingRepoStore) StoreRepoScanResult(result *share.ScanResult) error {
	return errors.New("report too large")
}

func TestRepoScanReportSubmitSurfacesStoreFailure(t *testing.T) {
	preTest()
	defer postTest()

	var mockCluster kv.MockCluster
	mockCluster.Init(nil, nil)
	clusHelper = &mockCluster
	cacher = &mockCache{}
	scanner = &failingRepoStore{}
	router.POST("/v1/scan/result/repository", handlerScanRepositorySubmit)

	body, err := json.Marshal(&api.RESTScanRepoSubmitData{
		Result: &share.ScanResult{ImageID: "img1", Digest: "sha256:1", Repository: "repo", Tag: "1"},
	})
	require.NoError(t, err)
	w := restCall("POST", "/v1/scan/result/repository", body, api.UserRoleAdmin)
	require.Equal(t, http.StatusInternalServerError, w.status)
}

func TestRepoScanSubmitRejectsImageIDWithSlash(t *testing.T) {
	preTest()
	defer postTest()

	var mockCluster kv.MockCluster
	mockCluster.Init(nil, nil)
	clusHelper = &mockCluster
	cacher = &mockCache{}
	scanner = &failingRepoStore{}
	router.POST("/v1/scan/result/repository", handlerScanRepositorySubmit)

	body, err := json.Marshal(&api.RESTScanRepoSubmitData{
		Result: &share.ScanResult{ImageID: "img1/1700000000-0000000000000000", Digest: "sha256:1", Repository: "repo", Tag: "1"},
	})
	require.NoError(t, err)
	w := restCall("POST", "/v1/scan/result/repository", body, api.UserRoleAdmin)
	require.Equal(t, http.StatusBadRequest, w.status)
}
