package rest

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/neuvector/neuvector/controller/api"
	"github.com/neuvector/neuvector/controller/common"
	"github.com/neuvector/neuvector/controller/kv"
	"github.com/neuvector/neuvector/share"
	"github.com/neuvector/neuvector/share/utils"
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
	updated, _, _, _ := workFedScanData(hashes, fedScanResp(map[string]*api.RESTFedImageScanResult{
		"nil-result":  nil,
		"nil-report":  {Hash: "h1", Summary: sum},
		"nil-summary": {Hash: "h2", Report: rpt},
	}), utils.NewSet())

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
	updated, _, _, _ := workFedScanData(hashes, fedScanResp(map[string]*api.RESTFedImageScanResult{
		"img1": {Hash: "h1", Summary: &share.CLUSRegistryImageSummary{}, Report: &share.CLUSScanReport{}},
	}), utils.NewSet())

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
			}), utils.NewSet())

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

// A registry whose image couldn't be written locally must be requested again in
// the next polling session.
func TestFedScanReportReportsRegistriesWithFailedWrites(t *testing.T) {
	preTest()
	defer postTest()

	ok := &api.RESTFedImageScanResult{Hash: "h1", Summary: &share.CLUSRegistryImageSummary{}, Report: &share.CLUSScanReport{}}
	cases := []struct {
		name      string
		saveErr   error
		deleteErr error
		want      []string
	}{
		{name: "all written", want: []string{}},
		{name: "save failed", saveErr: errors.New("down"), want: []string{"fed.reg"}},
		{name: "delete failed", deleteErr: errors.New("down"), want: []string{"fed.del"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var mockCluster kv.MockCluster
			mockCluster.Init(nil, nil)
			mockCluster.PutRegistryReportErr = c.saveErr
			mockCluster.DeleteRegistryReportErr = c.deleteErr
			clusHelper = &mockCluster

			resp := fedScanResp(map[string]*api.RESTFedImageScanResult{"img1": ok})
			resp.ScanResultData.DeletedScanResults = map[string][]string{"fed.del": {"img2"}}
			hashes := map[string]map[string]string{"fed.del": {"img2": "h2"}}
			failed := utils.NewSet()
			workFedScanData(hashes, resp, failed)

			require.ElementsMatch(t, c.want, failed.ToStringSlice())
		})
	}
}

func TestFedScanRevsToSave(t *testing.T) {
	cached := api.RESTFedScanDataRevs{
		RegConfigRev:   7,
		ScannedRegRevs: map[string]uint64{"fed.a": 1, "fed.b": 2},
		ScannedRepoRev: 3,
	}
	master := api.RESTFedScanDataRevs{
		RegConfigRev:   9,
		ScannedRegRevs: map[string]uint64{"fed.a": 5, "fed.b": 6, "fed.new": 4},
		ScannedRepoRev: 8,
	}

	cases := []struct {
		name   string
		failed []string
		want   share.CLUSFedScanRevisions
	}{
		{
			name: "all written",
			want: share.CLUSFedScanRevisions{
				RegConfigRev:   7,
				ScannedRegRevs: map[string]uint64{"fed.a": 5, "fed.b": 6, "fed.new": 4},
				ScannedRepoRev: 8,
			},
		},
		{
			// fed.b keeps its old revision; fed.new stays unknown; the repo keeps its own.
			name:   "some failed",
			failed: []string{"fed.b", "fed.new", common.RegistryFedRepoScanName},
			want: share.CLUSFedScanRevisions{
				RegConfigRev:   7,
				ScannedRegRevs: map[string]uint64{"fed.a": 5, "fed.b": 2},
				ScannedRepoRev: 3,
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := fedScanRevsToSave(cached, master, utils.NewSetFromStringSlice(c.failed))
			require.Equal(t, c.want, got)
			require.Equal(t, map[string]uint64{"fed.a": 5, "fed.b": 6, "fed.new": 4}, master.ScannedRegRevs, "the master's revisions must not be changed")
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

// Nothing is applied without the lock, so the caller must not save the master's
// revisions.
func TestFedScanDataNotAppliedWithoutLock(t *testing.T) {
	preTest()
	defer postTest()

	var mockCluster kv.MockCluster
	mockCluster.Init(nil, nil)
	mockCluster.AcquireLockErr = errors.New("lock timeout")
	clusHelper = &mockCluster

	_, _, _, err := workFedScanData(make(map[string]map[string]string), fedScanResp(map[string]*api.RESTFedImageScanResult{
		"img1": {Hash: "h1", Summary: &share.CLUSRegistryImageSummary{}, Report: &share.CLUSScanReport{}},
	}), utils.NewSet())

	require.ErrorIs(t, err, mockCluster.AcquireLockErr)
	require.Empty(t, mockCluster.ScanSums)
}
