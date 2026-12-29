package kv

import (
	"crypto/rand"
	"errors"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/neuvector/neuvector/share"
	"github.com/neuvector/neuvector/share/cluster"
	consulapi "github.com/neuvector/neuvector/share/cluster/api"
	"github.com/neuvector/neuvector/share/utils"
)

// Run with NV_TEST_CONSUL=1 against a disposable Consul agent.
func TestRegistryReportConsul(t *testing.T) {
	if os.Getenv("NV_TEST_CONSUL") != "1" {
		t.Skip("requires a disposable Consul agent")
	}
	client, err := consulapi.NewClient(consulapi.DefaultConfig())
	require.NoError(t, err)
	reg, err := utils.GetRandomID(8, "reg-test-")
	require.NoError(t, err)
	m := clusterHelper{}
	keys := func(id string) (string, string) {
		stateKey, dataKey := share.CLUSRegistryImageStateKey(reg, id), share.CLUSRegistryImageDataKey(reg, id)
		t.Cleanup(func() {
			_ = cluster.Delete(stateKey)
			_ = cluster.Delete(dataKey)
			_ = cluster.DeleteTree(dataKey + "/")
		})
		return stateKey, dataKey
	}
	acquire := func(lockKey string) cluster.LockInterface {
		lock, err := cluster.NewLock(lockKey, 30*time.Second)
		require.NoError(t, err)
		lost, err := lock.Lock(nil)
		require.NoError(t, err)
		require.NotNil(t, lost)
		t.Cleanup(func() {
			_ = lock.Unlock()
			_ = cluster.Delete(lockKey)
		})
		return lock
	}
	// pair returns the stored summary and report root with their revisions.
	pair := func(stateKey, dataKey string) [4]any {
		sum, sumRev, err := cluster.GetRev(stateKey)
		require.NoError(t, err)
		root, dataRev, err := cluster.GetRev(dataKey)
		require.NoError(t, err)
		return [4]any{string(sum), sumRev, string(root), dataRev}
	}
	chunkKeys := func(dataKey string) []string {
		k, err := cluster.GetStoreKeys(dataKey + "/")
		if errors.Is(err, cluster.ErrEmptyStore) {
			return nil
		}
		require.NoError(t, err)
		return k
	}
	payload := func(n int) []string {
		b := make([]byte, n)
		_, err := rand.Read(b)
		require.NoError(t, err)
		return []string{string(b)}
	}

	t.Run("legacy read cannot overwrite a newer report", func(t *testing.T) {
		const id = "legacy"
		stateKey, dataKey := keys(id)
		require.NoError(t, cluster.PutQuiet(dataKey, utils.GzipBytes([]byte(`{"Repository":"legacy"}`))))
		get := kvGet
		t.Cleanup(func() { kvGet = get })
		kvGet = func(key string) ([]byte, error) {
			value, err := get(key)
			if key == dataKey {
				kvGet = get
				sum := &share.CLUSRegistryImageSummary{ImageID: id, Author: "new"}
				require.NoError(t, m.PutRegistryImageSummaryAndReport(reg, id, "", sum,
					&share.CLUSScanReport{ScanResult: share.ScanResult{Repository: "new"}}, nil))
			}
			return value, err
		}

		report, err := m.ReadScanReport(dataKey)
		require.NoError(t, err)
		require.Equal(t, "legacy", report.Repository)
		require.Contains(t, pair(stateKey, dataKey)[0], `"author":"new"`)
		report, err = m.ReadScanReport(dataKey)
		require.NoError(t, err)
		require.Equal(t, "new", report.Repository)
	})

	t.Run("lost lock keeps the published pair", func(t *testing.T) {
		id := "lost"
		stateKey, dataKey := keys(id)
		lock := acquire("lock/" + reg + "-lost")
		oldSum, oldReport := taggedPair("old", false)
		oldSum.ImageID = id
		oldReport.Cmds = payload(600 * 1024)
		require.NoError(t, m.PutRegistryImageSummaryAndReport(reg, id, "", oldSum, oldReport, lock))
		before, chunks := pair(stateKey, dataKey), chunkKeys(dataKey)

		// The session ends while the new report is staged.
		memPutBinary := kvPutBinary
		t.Cleanup(func() { kvPutBinary = memPutBinary })
		kvPutBinary = func(key string, value []byte) error {
			_, err := client.Session().Destroy(lock.SessionID(), nil)
			require.NoError(t, err)
			return memPutBinary(key, value)
		}
		sum, report := taggedPair("new", false)
		sum.ImageID = id
		report.Cmds = payload(600 * 1024)
		require.ErrorIs(t, m.PutRegistryImageSummaryAndReport(reg, id, "", sum, report, lock), ErrScanReportSuperseded)

		require.Equal(t, before, pair(stateKey, dataKey))
		require.Equal(t, chunks, chunkKeys(dataKey), "the rejected save's chunks must be deleted")
		require.Equal(t, "old", decodeStoredReport(t, dataKey).Repository)
	})

	t.Run("successor publishes while a stale save stages", func(t *testing.T) {
		id, lockKey := "successor", "lock/"+reg+"-successor"
		_, dataKey := keys(id)
		stale := acquire(lockKey)

		memPutBinary := kvPutBinary
		t.Cleanup(func() { kvPutBinary = memPutBinary })
		kvPutBinary = func(key string, value []byte) error {
			kvPutBinary = memPutBinary
			_, err := client.Session().Destroy(stale.SessionID(), nil)
			require.NoError(t, err)
			sum, report := taggedPair("holder", false)
			sum.ImageID = id
			report.Cmds = payload(600 * 1024)
			require.NoError(t, m.PutRegistryImageSummaryAndReport(reg, id, "", sum, report, acquire(lockKey)))
			return memPutBinary(key, value)
		}
		sum, report := taggedPair("stale", false)
		sum.ImageID = id
		report.Cmds = payload(600 * 1024)
		require.ErrorIs(t, m.PutRegistryImageSummaryAndReport(reg, id, "", sum, report, stale), ErrScanReportSuperseded)

		gotSummary, _, err := m.GetRegistryImageSummaryRev(reg, id)
		require.NoError(t, err)
		require.Equal(t, "holder", gotSummary.Author)
		require.Equal(t, "holder", decodeStoredReport(t, dataKey).Repository)
		gen, _, err := currentReportGen(dataKey)
		require.NoError(t, err)
		for _, k := range chunkKeys(dataKey) {
			require.True(t, strings.HasPrefix(k, reportGenPrefix(dataKey, gen)), "chunk of the stale save left: %s", k)
		}
	})

	// 400 KiB fits one value but not a transaction, whose values are base64.
	t.Run("report that fits a value but not the transaction is chunked", func(t *testing.T) {
		id := "mid"
		_, dataKey := keys(id)
		sum, report := taggedPair("mid", false)
		sum.ImageID = id
		report.Cmds = payload(400 * 1024)
		require.NoError(t, m.PutRegistryImageSummaryAndReport(reg, id, "", sum, report, nil))
		gen, _, err := currentReportGen(dataKey)
		require.NoError(t, err)
		require.NotEmpty(t, gen)
		require.Equal(t, "mid", decodeStoredReport(t, dataKey).Repository)
	})

	// The size estimate must stay within what Consul accepts. The limit depends
	// on the key and summary lengths.
	t.Run("largest inline pair is accepted", func(t *testing.T) {
		stateKey, dataKey := keys("edge")
		sum := []byte(`{"image_id":"edge","status":"finished"}`)
		p := reportPair{stateKey: stateKey, dataKey: dataKey, sum: sum}
		limit := sort.Search(cluster.KVValueSizeMax, func(n int) bool {
			p.root = make([]byte, n)
			return !p.txn().FitsAtomic()
		}) - 1
		t.Logf("inline limit with %d+%d-byte keys and a %d-byte summary: %d bytes", len(stateKey), len(dataKey), len(sum), limit)

		inline := fakeGz(limit)
		require.NoError(t, putReportPair(stateKey, dataKey, sum, inline, nil, nil), "Consul must accept the largest inline pair")
		root, err := cluster.Get(dataKey)
		require.NoError(t, err)
		require.Equal(t, inline, root)

		chunked := fakeGz(limit + 1)
		require.NoError(t, putReportPair(stateKey, dataKey, sum, chunked, nil, nil))
		gen, _, err := currentReportGen(dataKey)
		require.NoError(t, err)
		require.NotEmpty(t, gen)
		got, err := getReport(dataKey)
		require.NoError(t, err)
		require.Equal(t, chunked, got)
	})

	t.Run("stale cleanup leaves successor intact", func(t *testing.T) {
		id := "delete"
		stateKey, dataKey := keys(id)
		oldSum, oldReport := taggedPair("old", false)
		oldSum.ImageID = id
		oldReport.Cmds = payload(600 * 1024)
		require.NoError(t, m.PutRegistryImageSummaryAndReport(reg, id, "", oldSum, oldReport, nil))
		oldGen, oldDataRev, err := currentReportGen(dataKey)
		require.NoError(t, err)
		require.NotEmpty(t, oldGen)
		_, oldStateRev, err := cluster.GetRev(stateKey)
		require.NoError(t, err)
		require.ErrorIs(t, deleteImageKeys(stateKey, oldStateRev, dataKey, oldDataRev+1, oldGen, nil), ErrScanReportSuperseded)
		gotSummary, _, err := m.GetRegistryImageSummaryRev(reg, id)
		require.NoError(t, err)
		require.Equal(t, "old", gotSummary.Author)
		require.Equal(t, "old", decodeStoredReport(t, dataKey).Repository)

		successor, report := taggedPair("successor", false)
		successor.ImageID = id
		report.Cmds = oldReport.Cmds

		deleteKeys := kvDeleteImage
		kvDeleteImage = func(state string, stateRev uint64, data string, dataRev uint64, gen string, lock cluster.LockInterface) error {
			// Finish a large replacement after cleanup captured both revisions.
			require.NoError(t, m.PutRegistryImageSummaryAndReport(reg, id, "", successor, report, nil))
			return deleteKeys(state, stateRev, data, dataRev, gen, lock)
		}
		t.Cleanup(func() { kvDeleteImage = deleteKeys })
		require.ErrorIs(t, m.DeleteRegistryImageSummaryAndReport(reg, id, "", oldSum, nil), ErrScanReportSuperseded)
		kvDeleteImage = deleteKeys
		// A fresh revision read is unsafe too if the original selection is stale.
		require.ErrorIs(t, m.DeleteRegistryImageSummaryAndReport(reg, id, "", oldSum, nil), ErrScanReportSuperseded)
		gotSummary, _, err = m.GetRegistryImageSummaryRev(reg, id)
		require.NoError(t, err)
		require.Equal(t, "successor", gotSummary.Author)
		require.Equal(t, "successor", decodeStoredReport(t, dataKey).Repository)
		gen, dataRev, err := currentReportGen(dataKey)
		require.NoError(t, err)
		require.NotEmpty(t, gen, "the real 512 KiB boundary must trigger chunking")

		unrelated := dataKey + "/unrelated/0"
		require.NoError(t, cluster.PutBinary(unrelated, []byte("staged")))
		_, stateRev, err := cluster.GetRev(stateKey)
		require.NoError(t, err)
		require.NoError(t, m.DeleteRegistryImageSummaryAndReport(reg, id, "", successor, nil))
		// Retrying with the same revisions after a lost response is idempotent.
		require.NoError(t, deleteImageKeys(stateKey, stateRev, dataKey, dataRev, gen, nil))
		_, err = cluster.Get(stateKey)
		require.ErrorIs(t, err, cluster.ErrKeyNotFound)
		_, err = cluster.Get(dataKey)
		require.ErrorIs(t, err, cluster.ErrKeyNotFound)
		_, err = cluster.Get(reportGenPrefix(dataKey, gen) + "0")
		require.ErrorIs(t, err, cluster.ErrKeyNotFound)
		got, err := cluster.Get(unrelated)
		require.NoError(t, err)
		require.Equal(t, "staged", string(got))
	})

	t.Run("expired writer cannot claim successor revision", func(t *testing.T) {
		id, lockKey := "save", "lock/"+reg
		_, dataKey := keys(id)
		stale := acquire(lockKey)
		oldSession := stale.SessionID()
		_, err := client.Session().Destroy(oldSession, nil)
		require.NoError(t, err)
		holder := acquire(lockKey)
		require.NotEqual(t, oldSession, holder.SessionID())
		newSum, newReport := taggedPair("holder", false)
		require.NoError(t, m.PutRegistryImageSummaryAndReport(reg, id, "", newSum, newReport, holder))

		// The stale worker only now reads its initial summary revision.
		sum, report := taggedPair("stale", false)
		require.ErrorIs(t, m.PutRegistryImageSummaryAndReport(reg, id, "", sum, report, stale), ErrScanReportSuperseded)
		gotSummary, _, err := m.GetRegistryImageSummaryRev(reg, id)
		require.NoError(t, err)
		require.Equal(t, "holder", gotSummary.Author)
		require.Equal(t, "holder", decodeStoredReport(t, dataKey).Repository)
	})
}
