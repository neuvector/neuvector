package rest

import (
	"encoding/json"
	"errors"
	"fmt"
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

func TestFedScanReportFailedWriteMarksFailed(t *testing.T) {
	preTest()
	defer postTest()

	cases := []struct {
		name       string
		err        error
		wantFailed bool
	}{
		{name: "save failed", err: errors.New("report too large"), wantFailed: true},
		{name: "another save replaced the summary", err: fmt.Errorf("x: %w", kv.ErrScanReportSuperseded)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var mockCluster kv.MockCluster
			mockCluster.Init(nil, nil)
			mockCluster.PutRegistryReportErr = c.err
			clusHelper = &mockCluster

			sum := &share.CLUSRegistryImageSummary{ImageID: "img1", Status: api.ScanStatusFinished}
			workFedScanData(make(map[string]map[string]string), fedScanResp(map[string]*api.RESTFedImageScanResult{
				"img1": {Hash: "h1", Summary: sum, Report: &share.CLUSScanReport{}},
			}))

			stored := mockCluster.ScanSums[share.CLUSRegistryImageStateKey("fed.reg", "img1")]
			if !c.wantFailed {
				require.Nil(t, stored, "another save's summary must not be overwritten")
				return
			}
			require.NotNil(t, stored)
			require.Equal(t, api.ScanStatusFailed, stored.Status)
			require.Equal(t, api.ScanStatusFinished, sum.Status, "the master's summary must not be changed")
		})
	}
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
