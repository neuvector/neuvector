package rest

import (
	"encoding/gob"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/neuvector/neuvector/controller/access"
	"github.com/neuvector/neuvector/controller/api"
	"github.com/neuvector/neuvector/controller/kv"
	"github.com/neuvector/neuvector/share"
	"github.com/neuvector/neuvector/share/cluster"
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
	updated, _, _, _ := workFedScanData(hashes, fedScanResp(map[string]*api.RESTFedImageScanResult{
		"img1": {Hash: "h1", Summary: &share.CLUSRegistryImageSummary{}, Report: &share.CLUSScanReport{}},
	}))

	require.Zero(t, updated)
	require.Empty(t, hashes["fed.reg"])
	require.Empty(t, mockCluster.ScanSums)
}

// A result that can't be written locally ends the polling session.
func TestFedScanReportFailedWriteEndsSession(t *testing.T) {
	preTest()
	defer postTest()

	ok := &api.RESTFedImageScanResult{Hash: "h1", Summary: &share.CLUSRegistryImageSummary{}, Report: &share.CLUSScanReport{}}
	cases := []struct {
		name               string
		saveErr, deleteErr error
	}{
		{name: "all written"},
		{name: "save failed", saveErr: errors.New("down")},
		{name: "delete failed", deleteErr: errors.New("down")},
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
			_, _, _, err := workFedScanData(hashes, resp)

			if c.saveErr == nil && c.deleteErr == nil {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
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
	}))

	require.ErrorIs(t, err, mockCluster.AcquireLockErr)
	require.Empty(t, mockCluster.ScanSums)
}

// fedPollCache is a managed cluster's view of the federation in a polling session.
type fedPollCache struct {
	mockCache
	master api.RESTFedMasterClusterInfo
	revs   api.RESTFedScanDataRevs
	hashes map[string]map[string]string
}

func (m *fedPollCache) GetFedMasterCluster(*access.AccessControl) api.RESTFedMasterClusterInfo {
	return m.master
}

func (m *fedPollCache) GetFedLocalJointCluster(*access.AccessControl) api.RESTFedJointClusterInfo {
	return api.RESTFedJointClusterInfo{ID: "joint", Secret: "joint secret"}
}

func (m *fedPollCache) GetFedLocalRestInfo(*access.AccessControl) (share.CLUSRestServerInfo, int8) {
	return share.CLUSRestServerInfo{}, const_no_proxy
}

func (m *fedPollCache) GetSystemConfigClusterName(*access.AccessControl) string {
	return "joint"
}

func (m *fedPollCache) GetFedScanDataRevisions(bool, bool) (api.RESTFedScanDataRevs, bool) {
	return m.revs, false
}

func (m *fedPollCache) GetFedScanResultHash(api.RESTFedScanDataRevs, api.RESTFedScanDataRevs) map[string]map[string]string {
	return m.hashes
}

// fedPollCluster fails the writes of chosen images and records the scan data
// revisions a polling session saves.
type fedPollCluster struct {
	*kv.MockCluster
	failSave, failDelete string
	saved                []share.CLUSFedScanRevisions
}

func (m *fedPollCluster) PutRegistryImageSummaryAndReport(name, id, fedRole string, sum *share.CLUSRegistryImageSummary, report *share.CLUSScanReport, lock cluster.LockInterface) error {
	if id == m.failSave {
		return errors.New("down")
	}
	return m.MockCluster.PutRegistryImageSummaryAndReport(name, id, fedRole, sum, report, lock)
}

func (m *fedPollCluster) DeleteRegistryImageSummaryAndReport(name, id, fedRole string, expected *share.CLUSRegistryImageSummary, lock cluster.LockInterface) error {
	if id == m.failDelete {
		return errors.New("down")
	}
	return m.MockCluster.DeleteRegistryImageSummaryAndReport(name, id, fedRole, expected, lock)
}

func (m *fedPollCluster) PutFedScanRevisions(revs *share.CLUSFedScanRevisions, rev *uint64) error {
	m.saved = append(m.saved, *revs)
	return nil
}

// Incomplete pages end the session without saving master revisions, so the
// next session asks again. The page's other results stay stored.
func TestFedScanPollStopsOnIncompletePage(t *testing.T) {
	cases := []struct {
		name                 string
		failSave, failDelete string
		masterSkipped, empty bool
	}{
		{name: "save fails", failSave: "img2"},
		{name: "delete fails", failDelete: "img3"},
		{name: "master skips one of several results", masterSkipped: true},
		{name: "master skips all results", masterSkipped: true, empty: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			preTest()
			t.Cleanup(postTest)
			var mock kv.MockCluster
			mock.Init(nil, nil)
			kvStore := &fedPollCluster{MockCluster: &mock, failSave: c.failSave, failDelete: c.failDelete}
			clusHelper = kvStore

			pages := 0
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				pages++
				result := &api.RESTFedImageScanResult{Hash: "h", Summary: &share.CLUSRegistryImageSummary{}, Report: &share.CLUSScanReport{}}
				resp := api.RESTPollFedScanDataResp{
					Result: _fedSuccess,
					ScanResultData: api.RESTFedScanResultData{
						UpdatedScanResults: map[string]map[string]*api.RESTFedImageScanResult{"fed.reg": {"img1": result, "img2": result}},
						DeletedScanResults: map[string][]string{"fed.reg": {"img3"}},
					},
					HasMoreScanResult:    pages == 1 && !c.empty,
					ThrottleTime:         1,
					IncompleteScanResult: pages == 1 && c.masterSkipped,
				}
				if resp.IncompleteScanResult && c.empty {
					resp.ScanResultData = api.RESTFedScanResultData{}
				}
				if err := gob.NewEncoder(w).Encode(&resp); err != nil {
					w.WriteHeader(http.StatusInternalServerError)
				}
			}))
			t.Cleanup(srv.Close)
			u, err := url.Parse(srv.URL)
			require.NoError(t, err)
			port, err := strconv.Atoi(u.Port())
			require.NoError(t, err)
			fedCache := &fedPollCache{
				master: api.RESTFedMasterClusterInfo{ID: "master", RestInfo: share.CLUSRestServerInfo{Server: u.Hostname(), Port: uint(port)}},
				revs:   api.RESTFedScanDataRevs{ScannedRegRevs: map[string]uint64{"fed.reg": 1}},
				hashes: map[string]map[string]string{"fed.reg": {"img3": "h3"}},
			}
			cacher = fedCache
			masterRevs := api.RESTFedScanDataRevs{ScannedRegRevs: map[string]uint64{"fed.reg": 2}}

			getFedRegScanData(false, share.CLUSFedSettings{}, masterRevs, 1)
			require.Equal(t, 1, pages, "no page may be requested after an incomplete result")
			require.Empty(t, kvStore.saved, "the master's revisions must not be saved")
			if !c.empty {
				require.Contains(t, mock.ScanSums, share.CLUSRegistryImageStateKey("fed.reg", "img1"), "the page's other results must stay stored")
			}

			// The next session gets the results again.
			kvStore.failSave, kvStore.failDelete = "", ""
			fedCache.hashes = map[string]map[string]string{"fed.reg": {"img3": "h3"}}
			getFedRegScanData(false, share.CLUSFedSettings{}, masterRevs, 1)
			require.Equal(t, 2, pages)
			require.Len(t, kvStore.saved, 1)
			require.Equal(t, masterRevs.ScannedRegRevs, kvStore.saved[0].ScannedRegRevs)
		})
	}
}
