package rest

import (
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/neuvector/neuvector/controller/api"
	"github.com/neuvector/neuvector/controller/kv"
	"github.com/neuvector/neuvector/share"
)

const testFedJoinToken = "00000000-0000-0000-0000-000000000001"

type fedMembershipMockCluster struct {
	kv.MockCluster
	puts    int
	readErr error
}

func (m *fedMembershipMockCluster) GetFedMembershipWithError() (*share.CLUSFedMembership, error) {
	if m.readErr != nil {
		return nil, m.readErr
	}
	return m.MockCluster.GetFedMembershipWithError()
}

func (m *fedMembershipMockCluster) PutFedMembership(s *share.CLUSFedMembership) error {
	m.puts++
	m.FedMembership = *s
	return nil
}

func newFedInitCfg(token string, allow bool) api.RESTFedDataCfgMap {
	return api.RESTFedDataCfgMap{
		PrimaryRestInfo:       share.CLUSRestServerInfo{Server: "primary.example", Port: 11443},
		JoinToken:             token,
		AllowSameK8sUidRejoin: allow,
	}
}

func TestApplyFedMasterInitCfg(t *testing.T) {
	// membership promoted before the two fields were stored
	m := &share.CLUSFedMembership{FedRole: api.FedRoleMaster}
	assert.True(t, applyFedMasterInitCfg(m, newFedInitCfg(testFedJoinToken, true)))
	assert.Equal(t, testFedJoinToken, m.MasterCluster.FixedJoinToken)
	assert.True(t, m.MasterCluster.AllowSameK8sUidRejoin)

	// already matches
	assert.False(t, applyFedMasterInitCfg(m, newFedInitCfg(testFedJoinToken, true)))

	// flag turned off in helm
	assert.True(t, applyFedMasterInitCfg(m, newFedInitCfg(testFedJoinToken, false)))
	assert.False(t, m.MasterCluster.AllowSameK8sUidRejoin)
	assert.Equal(t, testFedJoinToken, m.MasterCluster.FixedJoinToken)

	// token changed in helm
	other := "00000000-0000-0000-0000-000000000002"
	assert.True(t, applyFedMasterInitCfg(m, newFedInitCfg(other, false)))
	assert.Equal(t, other, m.MasterCluster.FixedJoinToken)
}

func TestSyncFedMasterInitCfgWith(t *testing.T) {
	oldHelper := clusHelper
	defer func() { clusHelper = oldHelper }()

	primaryYaml := []byte("cluster_name: primary\n" +
		"primary_rest_info:\n  server: primary.example\n  port: 11443\n" +
		"join_token: " + testFedJoinToken + "\n" +
		"allow_same_k8s_uid_rejoin: true\n")
	managedYaml := []byte("cluster_name: managed\n" +
		"primary_rest_info:\n  server: primary.example\n  port: 11443\n" +
		"managed_rest_info:\n  server: managed.example\n  port: 11443\n" +
		"join_token: " + testFedJoinToken + "\n" +
		"allow_same_k8s_uid_rejoin: true\n")
	noPrimaryYaml := []byte("cluster_name: primary\n" +
		"join_token: " + testFedJoinToken + "\n" +
		"allow_same_k8s_uid_rejoin: true\n")

	cfg := func(data []byte) func() ([]byte, error) {
		return func() ([]byte, error) { return data, nil }
	}
	leader := func() bool { return true }
	follower := func() bool { return false }

	newHelper := func(role string) *fedMembershipMockCluster {
		h := &fedMembershipMockCluster{}
		h.Init(nil, nil)
		h.FedMembership.FedRole = role
		clusHelper = h
		return h
	}

	// primary without the two fields -> both persisted, RestInfo untouched
	h := newHelper(api.FedRoleMaster)
	h.FedMembership.MasterCluster.RestInfo = share.CLUSRestServerInfo{Server: "other.example", Port: 1}
	oldToken, oldRejoin := _fixedJoinToken, _allowSameK8sUidRejoin
	_fixedJoinToken, _allowSameK8sUidRejoin = "", false
	defer func() { _fixedJoinToken, _allowSameK8sUidRejoin = oldToken, oldRejoin }()
	assert.NoError(t, syncFedMasterInitCfgWith(cfg(primaryYaml), leader))
	assert.Equal(t, 1, h.puts)
	assert.Equal(t, testFedJoinToken, h.FedMembership.MasterCluster.FixedJoinToken)
	assert.True(t, h.FedMembership.MasterCluster.AllowSameK8sUidRejoin)
	assert.Equal(t, testFedJoinToken, _fixedJoinToken)
	assert.True(t, _allowSameK8sUidRejoin)
	assert.Equal(t, "other.example", h.FedMembership.MasterCluster.RestInfo.Server)

	// second run is a no-op
	assert.NoError(t, syncFedMasterInitCfgWith(cfg(primaryYaml), leader))
	assert.Equal(t, 1, h.puts)

	// managed fedinitcfg -> membership unchanged
	h = newHelper(api.FedRoleMaster)
	assert.NoError(t, syncFedMasterInitCfgWith(cfg(managedYaml), leader))
	assert.Equal(t, 0, h.puts)
	assert.Equal(t, "", h.FedMembership.MasterCluster.FixedJoinToken)

	// fedinitcfg without valid primary rest info -> membership unchanged (same gate as handlefedcfg)
	h = newHelper(api.FedRoleMaster)
	assert.NoError(t, syncFedMasterInitCfgWith(cfg(noPrimaryYaml), leader))
	assert.Equal(t, 0, h.puts)

	// fedinitcfg absent -> no-op
	h = newHelper(api.FedRoleMaster)
	assert.NoError(t, syncFedMasterInitCfgWith(func() ([]byte, error) { return nil, os.ErrNotExist }, leader))
	assert.Equal(t, 0, h.puts)

	// fedinitcfg read failure -> error so the caller retries
	h = newHelper(api.FedRoleMaster)
	assert.Error(t, syncFedMasterInitCfgWith(func() ([]byte, error) { return nil, errors.New("read failed") }, leader))
	assert.Equal(t, 0, h.puts)

	// membership read failure -> error, not treated as "no membership"
	h = newHelper(api.FedRoleMaster)
	h.readErr = errors.New("kv unavailable")
	assert.Error(t, syncFedMasterInitCfgWith(cfg(primaryYaml), leader))
	assert.Equal(t, 0, h.puts)

	// lost leadership before commit -> no write
	h = newHelper(api.FedRoleMaster)
	assert.NoError(t, syncFedMasterInitCfgWith(cfg(primaryYaml), follower))
	assert.Equal(t, 0, h.puts)

	// not a primary -> membership unchanged
	for _, role := range []string{api.FedRoleNone, api.FedRoleJoint} {
		h = newHelper(role)
		assert.NoError(t, syncFedMasterInitCfgWith(cfg(primaryYaml), leader))
		assert.Equal(t, 0, h.puts)
		assert.False(t, h.FedMembership.MasterCluster.AllowSameK8sUidRejoin)
	}
}

func withFedInitCfgSyncStub(t *testing.T, fn func() error) {
	oldFn, oldWait, oldLeader := fedInitCfgSyncFunc, fedInitCfgSyncRetryWait, atomic.LoadUint32(&_isLeader)
	fedInitCfgSyncFunc = fn
	fedInitCfgSyncRetryWait = time.Millisecond
	atomic.StoreUint32(&_isLeader, 1)
	t.Cleanup(func() {
		fedInitCfgSyncFunc, fedInitCfgSyncRetryWait = oldFn, oldWait
		atomic.StoreUint32(&_isLeader, oldLeader)
	})
}

func waitFedInitCfgSyncIdle(t *testing.T) {
	assert.Eventually(t, func() bool {
		return atomic.LoadUint32(&_fedInitCfgSyncRunning) == 0 && atomic.LoadUint32(&_fedInitCfgSyncPending) == 0
	}, 2*time.Second, time.Millisecond)
}

func TestFedInitCfgSyncRetry(t *testing.T) {
	var calls int32
	withFedInitCfgSyncStub(t, func() error {
		if atomic.AddInt32(&calls, 1) < 3 {
			return errors.New("transient")
		}
		return nil
	})
	requestFedInitCfgSync()
	waitFedInitCfgSyncIdle(t)
	assert.Equal(t, int32(3), atomic.LoadInt32(&calls))
}

func TestFedInitCfgSyncRetryStopsWhenNotLeader(t *testing.T) {
	var calls int32
	withFedInitCfgSyncStub(t, func() error {
		atomic.AddInt32(&calls, 1)
		atomic.StoreUint32(&_isLeader, 0)
		return errors.New("transient")
	})
	requestFedInitCfgSync()
	waitFedInitCfgSyncIdle(t)
	assert.Equal(t, int32(1), atomic.LoadInt32(&calls))
}

func TestFedInitCfgSyncRequestDuringRunIsNotDropped(t *testing.T) {
	var calls int32
	started := make(chan struct{})
	release := make(chan struct{})
	withFedInitCfgSyncStub(t, func() error {
		if atomic.AddInt32(&calls, 1) == 1 {
			close(started)
			<-release
		}
		return nil
	})
	requestFedInitCfgSync()
	<-started
	requestFedInitCfgSync() // arrives while the first sync is still running
	close(release)
	waitFedInitCfgSyncIdle(t)
	assert.Equal(t, int32(2), atomic.LoadInt32(&calls))
}
