package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/neuvector/neuvector/share"
)

// An empty workload store is normal after all controllers were lost; the
// refresh must still report the containers the enforcer already runs.
func TestClusterRefreshContainersEmptyStore(t *testing.T) {
	var mu sync.Mutex
	var puts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodPut:
			puts = append(puts, r.URL.Path)
			_, _ = w.Write([]byte("true"))
		default:
			// Consul answers 404 when no key matches the prefix.
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	t.Setenv("CONSUL_HTTP_ADDR", strings.TrimPrefix(srv.URL, "http://"))

	oldHost, oldCache := Host, wlCacheMap
	defer func() { Host, wlCacheMap = oldHost, oldCache }()
	Host.ID = "host1"
	wlCacheMap = map[string]*workloadInfo{}
	wlCacheMap["c1"] = &workloadInfo{wl: &share.CLUSWorkload{ID: "c1"}}

	require.NoError(t, clusterRefreshContainers())

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{"/v1/kv/" + share.CLUSWorkloadKey("host1", "c1")}, puts)
}
