package scan

import (
	"errors"
	"fmt"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	"github.com/neuvector/neuvector/controller/api"
	"github.com/neuvector/neuvector/controller/common"
	"github.com/neuvector/neuvector/controller/kv"
	"github.com/neuvector/neuvector/controller/scheduler"
	"github.com/neuvector/neuvector/share"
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
	require.NoError(t, mockCluster.PutRegistryImageSummaryAndReport("reg", id, "", &share.CLUSRegistryImageSummary{ImageID: id}, previous))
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

func TestRepoScanStoreKeepsNewerCachedSummary(t *testing.T) {
	setupRepoScanStore(t)

	newer := &share.CLUSRegistryImageSummary{ImageID: sr1.ImageID, Status: api.ScanStatusFinished,
		ScannedAt: time.Now().Add(time.Hour), Images: []share.CLUSImage{{Repo: "other", Tag: "x"}}}
	repoScanRegistry.summary[sr1.ImageID] = newer

	result := sr1
	require.NoError(t, smd.StoreRepoScanResult(&result))
	require.Same(t, newer, repoScanRegistry.summary[sr1.ImageID], "an older completion must not replace a newer cached summary")
}
