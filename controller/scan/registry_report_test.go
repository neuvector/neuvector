package scan

import (
	"errors"
	"fmt"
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

func TestRegistryReportSaveFailureMarksVulnScanFailed(t *testing.T) {
	m, rs, id := setupReportSaveFailure(t)

	result := &share.ScanResult{
		Error:              share.ScanErrorCode_ScanErrNone,
		ScanTypesRequested: &share.ScanTypeMap{Vulnerability: true},
		Layers:             []*share.ScanLayerResult{{Digest: "sha256:1"}},
	}
	rs.checkAndPutImageResult(newTestScanContext(), id, result, scheduler.TaskActionDone)

	stored := m.ScanSums[share.CLUSRegistryImageStateKey("reg", id)]
	require.NotNil(t, stored)
	require.Equal(t, api.ScanStatusFailed, stored.Status)
	require.Equal(t, api.ScanStatusFailed, rs.summary[id].Status)
	require.Equal(t, "previous", m.ScanRpts[share.CLUSRegistryImageDataKey("reg", id)].Namespace)
}

func TestRegistryReportSaveFailureMarksSignatureScanFailed(t *testing.T) {
	m, rs, id := setupReportSaveFailure(t)

	result := &share.ScanResult{
		ScanTypesRequested: &share.ScanTypeMap{Signature: true},
		SignatureInfo:      &share.ScanSignatureInfo{VerificationError: share.ScanErrorCode_ScanErrNone},
	}
	rs.checkAndPutImageResult(newTestScanContext(), id, result, scheduler.TaskActionDone)

	stored := m.ScanSums[share.CLUSRegistryImageStateKey("reg", id)]
	require.NotNil(t, stored)
	require.Equal(t, api.ScanStatusFailed, stored.SignatureStatus)
	require.Equal(t, api.ScanStatusFailed, stored.Status, "the image must not stay Finished when its report wasn't saved")
	require.Equal(t, "previous", m.ScanRpts[share.CLUSRegistryImageDataKey("reg", id)].Namespace)
}

// If another save replaced the summary, it must not be overwritten with Failed.
func TestRegistryReportSaveSupersededKeepsOtherSummary(t *testing.T) {
	m, rs, id := setupReportSaveFailure(t)
	m.PutRegistryReportErr = fmt.Errorf("failed to store scan report: %w", kv.ErrScanReportSuperseded)
	key := share.CLUSRegistryImageStateKey("reg", id)
	other := m.ScanSums[key]

	result := &share.ScanResult{
		Error:              share.ScanErrorCode_ScanErrNone,
		ScanTypesRequested: &share.ScanTypeMap{Vulnerability: true},
	}
	rs.checkAndPutImageResult(newTestScanContext(), id, result, scheduler.TaskActionDone)

	require.Same(t, other, m.ScanSums[key], "another save's summary must not be overwritten")
}

func TestRepoScanReportSaveFailureKeepsSummaryOut(t *testing.T) {
	preTest()
	defer postTest()

	var mockCluster kv.MockCluster
	mockCluster.Init([]*share.CLUSPolicyRule{}, []*share.CLUSGroup{})
	mockCluster.PutRegistryReportErr = errors.New("report too large")
	clusHelper = &mockCluster
	smd.mutexLog = log.New()
	newRepoScanRegistry(common.RegistryRepoScanName)

	result := sr1
	require.Error(t, smd.StoreRepoScanResult(&result))
	_, ok := repoScanRegistry.summary[sr1.ImageID]
	require.False(t, ok, "a summary whose report was not saved must not be cached")
}

func TestRepoScanReportSaveFailureMarksFailed(t *testing.T) {
	m := setupRepoScanStore(t)
	saveErr := errors.New("report too large")
	m.PutRegistryReportErr = saveErr

	result := sr1
	require.ErrorIs(t, smd.StoreRepoScanResult(&result), saveErr, "the save error must be returned")

	stored := m.ScanSums[share.CLUSRegistryImageStateKey(common.RegistryRepoScanName, sr1.ImageID)]
	require.NotNil(t, stored)
	require.Equal(t, api.ScanStatusFailed, stored.Status)
	require.Equal(t, []share.CLUSImage{{Repo: sr1.Repository, Tag: sr1.Tag}}, stored.Images)
}

func TestRepoScanReportSaveSupersededKeepsOtherSummary(t *testing.T) {
	m := setupRepoScanStore(t)
	m.PutRegistryReportErr = fmt.Errorf("failed to store scan report: %w", kv.ErrScanReportSuperseded)

	result := sr1
	require.Error(t, smd.StoreRepoScanResult(&result))
	require.Empty(t, m.ScanSums, "another save's summary must not be overwritten")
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

// A tag whose save didn't finish must be accepted again, without being listed
// twice. A Finished tag is not saved again.
func TestRepoScanResubmitSameTag(t *testing.T) {
	cases := []struct {
		status   string
		wantSave bool
	}{
		{status: api.ScanStatusFailed, wantSave: true},
		{status: api.ScanStatusScanning, wantSave: true},
		{status: api.ScanStatusFinished, wantSave: false},
	}
	for _, c := range cases {
		t.Run(c.status, func(t *testing.T) {
			m := setupRepoScanStore(t)
			tag := share.CLUSImage{Repo: sr1.Repository, Tag: sr1.Tag}
			repoScanRegistry.summary[sr1.ImageID] = &share.CLUSRegistryImageSummary{
				ImageID: sr1.ImageID, Status: c.status, Images: []share.CLUSImage{tag},
			}

			result := sr1
			require.NoError(t, smd.StoreRepoScanResult(&result))

			stored := m.ScanSums[share.CLUSRegistryImageStateKey(common.RegistryRepoScanName, sr1.ImageID)]
			if !c.wantSave {
				require.Nil(t, stored, "a Finished tag must not be saved again")
				return
			}
			require.NotNil(t, stored)
			require.Equal(t, api.ScanStatusFinished, stored.Status)
			require.Equal(t, []share.CLUSImage{tag}, stored.Images)
		})
	}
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

// While an image is being saved, or after its save failed, the stored report
// may be the previous scan's. None of it may be served until a save finishes.
func TestRegistryResultsHiddenUntilSaved(t *testing.T) {
	name, id := common.RegistryRepoScanName, sr1.ImageID
	visible := servedResult{SummaryCriticals: 2, ReportVuls: 5, LayerVuls: 5, Listed: true, Benches: true, Asset: true}
	hidden := servedResult{}

	cases := []struct {
		name string
		// apply changes the image's state after a Finished result was applied.
		apply func(sum *share.CLUSRegistryImageSummary, vpf scanUtils.VPFInterface)
		want  servedResult
	}{
		{
			name: "failed summary from KV",
			apply: func(sum *share.CLUSRegistryImageSummary, vpf scanUtils.VPFInterface) {
				failed := *sum
				failed.Status = api.ScanStatusFailed
				RegistryImageStateUpdate(name, id, &failed, true, vpf)
			},
			want: hidden,
		},
		{
			name: "scanning summary from KV",
			apply: func(sum *share.CLUSRegistryImageSummary, vpf scanUtils.VPFInterface) {
				scanning := *sum
				scanning.Status = api.ScanStatusScanning
				RegistryImageStateUpdate(name, id, &scanning, true, vpf)
			},
			want: hidden,
		},
		{
			// The scanner marks its cached summary Failed before the watcher
			// applies the stored one.
			name: "failed before the watcher runs",
			apply: func(*share.CLUSRegistryImageSummary, scanUtils.VPFInterface) {
				repoScanRegistry.summary[id].Status = api.ScanStatusFailed
			},
			want: hidden,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := setupRepoScanStore(t)
			setupAssetDB(t)
			vpf := testVPF()

			result := sr1
			result.Layers = []*share.ScanLayerResult{{Digest: "sha256:1", Vuls: sr1.Vuls}}
			require.NoError(t, smd.StoreRepoScanResult(&result))
			sum := m.ScanSums[share.CLUSRegistryImageStateKey(name, id)]
			RegistryImageStateUpdate(name, id, sum, true, vpf)
			require.Equal(t, visible, serveResult(t, name, id, vpf))

			c.apply(sum, vpf)
			require.Equal(t, c.want, serveResult(t, name, id, vpf))

			// A save that finishes makes the results visible again.
			finished := *sum
			finished.Status = api.ScanStatusFinished
			RegistryImageStateUpdate(name, id, &finished, true, vpf)
			require.Equal(t, visible, serveResult(t, name, id, vpf))
		})
	}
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

func TestRepoScanStoreKeepsNewerCachedSummary(t *testing.T) {
	setupRepoScanStore(t)

	newer := &share.CLUSRegistryImageSummary{ImageID: sr1.ImageID, Status: api.ScanStatusFinished,
		ScannedAt: time.Now().Add(time.Hour), Images: []share.CLUSImage{{Repo: "other", Tag: "x"}}}
	repoScanRegistry.summary[sr1.ImageID] = newer

	result := sr1
	require.NoError(t, smd.StoreRepoScanResult(&result))
	require.Same(t, newer, repoScanRegistry.summary[sr1.ImageID], "an older completion must not replace a newer cached summary")
}

// A submission whose save fails hides the image's results until the same tag is
// submitted again and saved.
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
		RegistryImageStateUpdate(name, id, &stored, true, vpf)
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
	require.Equal(t, api.ScanStatusFailed, m.ScanSums[key].Status)
	require.Equal(t, servedResult{}, serveResult(t, name, id, vpf))

	// Submitting that tag again saves it.
	m.PutRegistryReportErr = nil
	require.NoError(t, smd.StoreRepoScanResult(&second))
	applyStored()
	require.Equal(t, api.ScanStatusFinished, m.ScanSums[key].Status)
	require.Equal(t, []share.CLUSImage{{Repo: sr1.Repository, Tag: sr1.Tag}, {Repo: sr1.Repository, Tag: "latest"}}, m.ScanSums[key].Images)
	require.Equal(t, visible, serveResult(t, name, id, vpf))
}

// If neither the report nor the Failed status can be saved, the registry
// scanner still stops serving the previous results.
func TestRegistryResultsHiddenWhenFailedStatusIsNotSaved(t *testing.T) {
	preTest()
	t.Cleanup(postTest)
	var m kv.MockCluster
	m.Init([]*share.CLUSPolicyRule{}, []*share.CLUSGroup{})
	clusHelper = &m
	smd.mutexLog = log.New()
	setupAssetDB(t)
	vpf := testVPF()

	const name, id = "reg", "img1"
	rs := newRegistry(&share.CLUSRegistryConfig{Name: name, Type: share.RegistryTypeDocker})
	regMap[name] = rs
	t.Cleanup(func() { delete(regMap, name) })

	sum := &share.CLUSRegistryImageSummary{ImageID: id, Status: api.ScanStatusFinished, ScannedAt: time.Now(),
		Images: []share.CLUSImage{{Repo: "repo", Tag: "1"}}}
	report := &share.CLUSScanReport{ScanResult: share.ScanResult{Vuls: sr1.Vuls, Cmds: sr1.Cmds,
		Layers: []*share.ScanLayerResult{{Digest: "sha256:1", Vuls: sr1.Vuls}}}}
	require.NoError(t, m.PutRegistryImageSummaryAndReport(name, id, "", sum, report, nil))
	RegistryImageStateUpdate(name, id, m.GetRegistryImageSummary(name, id), true, vpf)
	require.Equal(t, servedResult{SummaryCriticals: 2, ReportVuls: 5, LayerVuls: 5, Listed: true, Benches: true, Asset: true},
		serveResult(t, name, id, vpf))

	m.PutRegistryReportErr = errors.New("down")
	m.PutRegistrySummaryErr = errors.New("down")
	result := &share.ScanResult{
		Error:              share.ScanErrorCode_ScanErrNone,
		ScanTypesRequested: &share.ScanTypeMap{Vulnerability: true},
		Vuls:               sr1.Vuls,
	}
	rs.checkAndPutImageResult(newTestScanContext(), id, result, scheduler.TaskActionDone)

	require.Equal(t, servedResult{}, serveResult(t, name, id, vpf))
}

// The asset database stores one row per image ID. Hiding an image in one
// registry must not remove the results another registry shows for it.
func TestHiddenResultKeepsSharedImageResults(t *testing.T) {
	m := setupRepoScanStore(t)
	setupAssetDB(t)
	vpf := testVPF()
	id := sr1.ImageID
	visible := servedResult{SummaryCriticals: 2, ReportVuls: 5, LayerVuls: 5, Listed: true, Benches: true, Asset: true}

	const name = "reg"
	regMap[name] = newRegistry(&share.CLUSRegistryConfig{Name: name, Type: share.RegistryTypeDocker})
	t.Cleanup(func() { delete(regMap, name) })

	// The same image is a repo scan result and an image of registry "reg".
	result := sr1
	result.Layers = []*share.ScanLayerResult{{Digest: "sha256:1", Vuls: sr1.Vuls}}
	require.NoError(t, smd.StoreRepoScanResult(&result))
	RegistryImageStateUpdate(common.RegistryRepoScanName, id, m.GetRegistryImageSummary(common.RegistryRepoScanName, id), true, vpf)
	sum := &share.CLUSRegistryImageSummary{ImageID: id, Status: api.ScanStatusFinished, ScannedAt: time.Now(),
		Images: []share.CLUSImage{{Repo: "repo", Tag: "1"}}}
	require.NoError(t, m.PutRegistryImageSummaryAndReport(name, id, "", sum, &share.CLUSScanReport{ScanResult: result}, nil))
	RegistryImageStateUpdate(name, id, m.GetRegistryImageSummary(name, id), true, vpf)

	// "reg" starts rescanning the image.
	scanning := *sum
	scanning.Status = api.ScanStatusScanning
	RegistryImageStateUpdate(name, id, &scanning, true, vpf)

	require.Equal(t, servedResult{}, serveResult(t, name, id, vpf))
	require.Equal(t, visible, serveResult(t, common.RegistryRepoScanName, id, vpf))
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
