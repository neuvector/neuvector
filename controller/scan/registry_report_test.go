package scan

import (
	"errors"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	"github.com/neuvector/neuvector/controller/access"
	"github.com/neuvector/neuvector/controller/api"
	"github.com/neuvector/neuvector/controller/common"
	"github.com/neuvector/neuvector/controller/kv"
	"github.com/neuvector/neuvector/controller/scheduler"
	"github.com/neuvector/neuvector/db"
	"github.com/neuvector/neuvector/share"
	scanUtils "github.com/neuvector/neuvector/share/scan"
)

func setupReportSaveFailure(t *testing.T) (*kv.MockCluster, *Registry, string) {
	t.Helper()
	preTest()
	t.Cleanup(postTest)

	var mockCluster kv.MockCluster
	mockCluster.Init([]*share.CLUSPolicyRule{}, []*share.CLUSGroup{})
	clusHelper = &mockCluster
	smd.mutexLog = log.New()

	const id = "img1"
	rs := newRegistry(&share.CLUSRegistryConfig{Name: "reg", Type: share.RegistryTypeDocker})
	rs.summary[id] = &share.CLUSRegistryImageSummary{ImageID: id, Status: api.ScanStatusScanning}

	previous := &share.CLUSScanReport{ScanResult: share.ScanResult{Namespace: "previous"}}
	require.NoError(t, mockCluster.PutRegistryImageSummaryAndReport("reg", id, "", &share.CLUSRegistryImageSummary{ImageID: id}, previous, nil))
	mockCluster.PutRegistryReportErr = errors.New("report too large")
	return &mockCluster, rs, id
}

// A save that fails leaves the stored summary and report as they were.
func TestRegistryReportSaveFailureKeepsStoredPair(t *testing.T) {
	results := map[string]*share.ScanResult{
		"vulnerability": {
			Error:              share.ScanErrorCode_ScanErrNone,
			ScanTypesRequested: &share.ScanTypeMap{Vulnerability: true},
			Layers:             []*share.ScanLayerResult{{Digest: "sha256:1"}},
		},
		"signature": {
			ScanTypesRequested: &share.ScanTypeMap{Signature: true},
			SignatureInfo:      &share.ScanSignatureInfo{VerificationError: share.ScanErrorCode_ScanErrNone},
		},
	}
	for name, result := range results {
		t.Run(name, func(t *testing.T) {
			m, rs, id := setupReportSaveFailure(t)
			key := share.CLUSRegistryImageStateKey("reg", id)
			stored := m.ScanSums[key]
			prior := *rs.summary[id]

			rs.checkAndPutImageResult(newTestScanContext(), id, result, scheduler.TaskActionDone)

			require.Equal(t, prior, *rs.summary[id], "a failed publication must not change the local summary")
			require.Same(t, stored, m.ScanSums[key])
			require.Empty(t, stored.Status)
			require.Equal(t, "previous", m.ScanRpts[share.CLUSRegistryImageDataKey("reg", id)].Namespace)
		})
	}
}

func TestRepoScanReportSaveFailureKeepsSummaryOut(t *testing.T) {
	m := setupRepoScanStore(t)
	saveErr := errors.New("report too large")
	m.PutRegistryReportErr = saveErr

	result := sr1
	require.ErrorIs(t, smd.StoreRepoScanResult(&result), saveErr, "the save error must be returned")
	_, ok := repoScanRegistry.summary[sr1.ImageID]
	require.False(t, ok, "a summary whose report was not saved must not be cached")
	require.Empty(t, m.ScanSums)
}

func setupRepoScanStore(t *testing.T) *kv.MockCluster {
	t.Helper()
	preTest()
	t.Cleanup(postTest)

	var mockCluster kv.MockCluster
	mockCluster.Init([]*share.CLUSPolicyRule{}, []*share.CLUSGroup{})
	clusHelper = &mockCluster
	smd.mutexLog = log.New()
	newRepoScanRegistry(common.RegistryRepoScanName)
	return &mockCluster
}

func TestRepoScanStoreFailsWithoutClusterLock(t *testing.T) {
	m := setupRepoScanStore(t)
	m.AcquireLockErr = errors.New("lock timeout")

	result := sr1
	require.Error(t, smd.StoreRepoScanResult(&result))
	require.Empty(t, m.ScanRpts, "nothing may be written without the repo scan lock")
}

// stateUpdate applies sum with the stored report, as the watcher does.
func stateUpdate(name, id string, sum *share.CLUSRegistryImageSummary, calculateLayers bool, vpf scanUtils.VPFInterface) {
	RegistryImageStateUpdate(name, id, sum, clusHelper.GetScanReport(share.CLUSRegistryImageDataKey(name, id)), calculateLayers, vpf)
}

// setupAssetDB creates the vulnerability asset database at its absolute path.
// The local variant is relative to the working directory, where a connection
// reopened after the test would create it. The database stays open for later
// tests: package db can't close it.
func setupAssetDB(t *testing.T) {
	t.Helper()
	require.NoError(t, db.CreateVulAssetDb(false))
}

// testVPF returns a vulnerability profile filter that keeps every vulnerability.
func testVPF() scanUtils.VPFInterface {
	return scanUtils.MakeVulnerabilityProfileFilter(&api.RESTVulnerabilityProfile{})
}

// servedResult is what the readers return for one image.
type servedResult struct {
	SummaryCriticals int  // vulnerability count in the image list
	ReportVuls       int  // vulnerabilities in the image report
	LayerVuls        int  // vulnerabilities in the layers report
	Listed           bool // listed by GetRegistryVulnerabilities
	Benches          bool // listed by GetRegistryBenches
	Asset            bool // listed by the asset views
}

func serveResult(t *testing.T, name, id string, vpf scanUtils.VPFInterface) servedResult {
	t.Helper()
	acc := access.NewReaderAccessControl()
	var got servedResult
	for _, s := range smd.GetRegistryImageSummary(name, vpf, acc) {
		if s.ImageID == id {
			got.SummaryCriticals = s.CriticalVuls
		}
	}
	rpt, err := smd.GetRegistryImageReport(name, id, vpf, "", nil, acc)
	require.NoError(t, err)
	got.ReportVuls = len(rpt.Vuls)
	layers, err := smd.GetRegistryLayersReport(name, id, vpf, "", acc)
	require.NoError(t, err)
	for _, l := range layers.Layers {
		got.LayerVuls += len(l.Vuls)
	}
	vmap, _, err := smd.GetRegistryVulnerabilities(name, vpf, "", acc)
	require.NoError(t, err)
	_, got.Listed = vmap[id]
	cmap, _, err := smd.GetRegistryBenches(name, nil, acc)
	require.NoError(t, err)
	_, got.Benches = cmap[id]
	ids, err := smd.GetRegistryImagesIDs(name, vpf, "", acc)
	require.NoError(t, err)
	for _, i := range ids {
		got.Asset = got.Asset || i == id
	}
	return got
}

// gRPC submissions reach StoreRepoScanResult without the REST handler's check.
// An image ID like "<id>/<generation>/0" would overwrite a chunk of another
// image's report.
func TestRepoScanStoreRejectsInvalidImageID(t *testing.T) {
	for _, id := range []string{"", "img1/1700000000-0000000000000000/0"} {
		t.Run(id, func(t *testing.T) {
			m := setupRepoScanStore(t)
			result := sr1
			result.ImageID = id
			require.Error(t, smd.StoreRepoScanResult(&result))
			require.Empty(t, m.ScanRpts, "nothing may be written")
			require.Empty(t, m.ScanSums, "nothing may be written")
		})
	}
}

func TestRepoScanStoreMergesTagsWithStoredSummary(t *testing.T) {
	m := setupRepoScanStore(t)
	first := sr1
	require.NoError(t, smd.StoreRepoScanResult(&first))
	// Another controller submits the same image under a new tag before its
	// watcher has noticed the first submission.
	delete(repoScanRegistry.summary, first.ImageID)
	second := first
	second.Tag = "latest"
	require.NoError(t, smd.StoreRepoScanResult(&second))
	key := share.CLUSRegistryImageStateKey(common.RegistryRepoScanName, first.ImageID)
	require.Equal(t, []share.CLUSImage{{Repo: first.Repository, Tag: first.Tag}, {Repo: first.Repository, Tag: "latest"}}, m.ScanSums[key].Images)
}

func TestRegistryTagRemovalPersistsBeforeFinalDelete(t *testing.T) {
	m, rs, id := setupReportSaveFailure(t)
	m.PutRegistryReportErr = nil
	first := share.CLUSImage{Repo: "repo", Tag: "first"}
	last := share.CLUSImage{Repo: "repo", Tag: "last"}
	prior := &share.CLUSRegistryImageSummary{ImageID: id, Status: api.ScanStatusFinished, Images: []share.CLUSImage{first, last}}
	rs.summary[id] = prior
	rs.image2ID[first], rs.image2ID[last] = id, id
	require.NoError(t, m.PutRegistryImageSummaryAndReport("reg", id, "", prior, &share.CLUSScanReport{}, nil))
	key := share.CLUSRegistryImageStateKey("reg", id)

	rs.imageScanDelete(&first)
	require.Equal(t, []share.CLUSImage{last}, m.ScanSums[key].Images)
	require.NotContains(t, rs.image2ID, first)
	require.Contains(t, m.ScanRpts, share.CLUSRegistryImageDataKey("reg", id))

	rs.imageScanDelete(&last)
	require.NotContains(t, m.ScanSums, key)
	require.NotContains(t, m.ScanRpts, share.CLUSRegistryImageDataKey("reg", id))
}

func TestRepoScanStoreKeepsNewerCachedSummary(t *testing.T) {
	setupRepoScanStore(t)

	newer := &share.CLUSRegistryImageSummary{ImageID: sr1.ImageID, Status: api.ScanStatusFinished,
		ScannedAt: time.Now().Add(time.Hour), Images: []share.CLUSImage{{Repo: "other", Tag: "x"}}}
	repoScanRegistry.summary[sr1.ImageID] = newer

	result := sr1
	require.NoError(t, smd.StoreRepoScanResult(&result))
	require.Same(t, newer, repoScanRegistry.summary[sr1.ImageID], "an older completion must not replace a newer cached summary")
}

// A submission whose save fails leaves the image's saved results visible. The
// same tag submitted again is saved.
func TestRepoScanFailedSubmissionThenResubmitted(t *testing.T) {
	m := setupRepoScanStore(t)
	setupAssetDB(t)
	vpf := testVPF()
	name, id := common.RegistryRepoScanName, sr1.ImageID
	key := share.CLUSRegistryImageStateKey(name, id)
	visible := servedResult{SummaryCriticals: 2, ReportVuls: 5, LayerVuls: 5, Listed: true, Benches: true, Asset: true}
	// applyStored applies the stored summary, as the watcher does.
	applyStored := func() {
		stored := *m.ScanSums[key]
		stateUpdate(name, id, &stored, true, vpf)
	}

	first := sr1
	first.Layers = []*share.ScanLayerResult{{Digest: "sha256:1", Vuls: sr1.Vuls}}
	require.NoError(t, smd.StoreRepoScanResult(&first))
	applyStored()
	require.Equal(t, visible, serveResult(t, name, id, vpf))

	// The same image under another tag fails to save.
	second := first
	second.Tag = "latest"
	m.PutRegistryReportErr = errors.New("down")
	require.Error(t, smd.StoreRepoScanResult(&second))
	applyStored()
	require.Equal(t, []share.CLUSImage{{Repo: sr1.Repository, Tag: sr1.Tag}}, m.ScanSums[key].Images)
	require.Equal(t, visible, serveResult(t, name, id, vpf))

	// Submitting that tag again saves it.
	m.PutRegistryReportErr = nil
	require.NoError(t, smd.StoreRepoScanResult(&second))
	applyStored()
	require.Equal(t, api.ScanStatusFinished, m.ScanSums[key].Status)
	require.Equal(t, []share.CLUSImage{{Repo: sr1.Repository, Tag: sr1.Tag}, {Repo: sr1.Repository, Tag: "latest"}}, m.ScanSums[key].Images)
	require.Equal(t, visible, serveResult(t, name, id, vpf))
}

// A partial scan takes the rest of its report from the previous one. If that one
// can't be read, the image must not be Finished without its vulnerabilities.
func TestRegistryPartialScanWithUnreadablePreviousReport(t *testing.T) {
	vulnOnly := share.ScanTypeMap{Vulnerability: true}
	signatureOnly := share.ScanTypeMap{Signature: true}
	cases := []struct {
		name            string
		requested       share.ScanTypeMap
		scanErr         share.ScanErrorCode
		signatureDigest string
		wantStatus      string
		wantSignature   string
		wantSaved       bool
	}{
		{
			name: "signature only", requested: signatureOnly, signatureDigest: "sha256:sig",
			wantStatus: api.ScanStatusFailed, wantSignature: api.ScanStatusFailed,
		},
		{
			name: "failed vuln scan with a good signature scan", requested: share.ScanTypeMap{Vulnerability: true, Signature: true},
			scanErr: share.ScanErrorCode_ScanErrNetwork, signatureDigest: "sha256:sig",
			wantStatus: api.ScanStatusFailed, wantSignature: api.ScanStatusFailed,
		},
		{
			// The vulnerabilities are new; only the signature has to be redone.
			name: "vuln only, signed image", requested: vulnOnly, signatureDigest: "sha256:sig",
			wantStatus: api.ScanStatusFinished, wantSignature: api.ScanStatusFailed, wantSaved: true,
		},
		{
			name: "vuln only, unsigned image", requested: vulnOnly,
			wantStatus: api.ScanStatusFinished, wantSignature: api.ScanStatusFinished, wantSaved: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, rs, id := setupReportSaveFailure(t)
			m.PutRegistryReportErr = nil
			m.GetScanReportErr = errors.New("chunk 1: key not found")
			rs.summary[id].SignatureDigest = c.signatureDigest
			rs.summary[id].SignatureStatus = api.ScanStatusFinished

			rs.checkAndPutImageResult(newTestScanContext(), id, &share.ScanResult{
				Error:              c.scanErr,
				Namespace:          "new",
				ScanTypesRequested: &c.requested,
				SignatureInfo:      &share.ScanSignatureInfo{},
			}, scheduler.TaskActionDone)

			stored := m.ScanSums[share.CLUSRegistryImageStateKey("reg", id)]
			require.NotNil(t, stored)
			require.Equal(t, c.wantStatus, stored.Status)
			require.Equal(t, c.wantSignature, stored.SignatureStatus)
			wantReport := "previous"
			if c.wantSaved {
				wantReport = "new"
			}
			require.Equal(t, wantReport, m.ScanRpts[share.CLUSRegistryImageDataKey("reg", id)].Namespace)
		})
	}
}
