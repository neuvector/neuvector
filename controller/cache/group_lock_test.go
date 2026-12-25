package cache

import (
	"testing"
	"time"

	"github.com/neuvector/neuvector/controller/kv"
	"github.com/neuvector/neuvector/share"
	"github.com/neuvector/neuvector/share/cluster"
)

func expectBlocked(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
		t.Error("groupCacheMap was accessed without cacheMutex")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestGetGroupTakesCacheMutex(t *testing.T) {
	preTest()
	defer postTest()

	done := make(chan struct{})
	cacheMutex.Lock()
	go func() {
		getGroup("nv.test")
		close(done)
	}()
	expectBlocked(t, done)
	cacheMutex.Unlock()
	<-done
}

func TestRmEmptyGroupsTakesCacheMutex(t *testing.T) {
	preTest()
	defer postTest()

	var mockCluster kv.MockCluster
	mockCluster.Init(nil, nil)
	clusHelper = &mockCluster
	cctx.EvQueue = &cluster.MockEvQueue{}

	wasLeader := cacher.isLeader
	cacher.isLeader = true
	defer func() { cacher.isLeader = wasLeader }()

	const name = "nv.gone" // cached, but not in the KV store
	groupCacheMap[name] = &groupCache{group: &share.CLUSGroup{Name: name}}
	emptyGroups = []string{name}

	done := make(chan struct{})
	cacheMutex.RLock()
	go func() {
		rmEmptyGroupsFromCluster()
		close(done)
	}()
	expectBlocked(t, done)
	if _, ok := groupCacheMap[name]; !ok {
		t.Error("group removed while a reader held cacheMutex")
	}
	cacheMutex.RUnlock()
	<-done

	if _, ok := groupCacheMap[name]; ok {
		t.Error("group was not removed")
	}
}
