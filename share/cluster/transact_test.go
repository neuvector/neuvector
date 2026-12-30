package cluster

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestApplyAtomicRejectsOnlyOversizedPut(t *testing.T) {
	txn := Transact()
	txn.PutQuiet("report", make([]byte, KVValueSizeMax))
	ok, err := txn.ApplyAtomic()
	require.Error(t, err)
	require.False(t, ok)
}

func TestFitsAtomic(t *testing.T) {
	small := Transact()
	small.PutRev("k", make([]byte, 100), 0)
	require.True(t, small.FitsAtomic())

	// A put over the value limit is dropped; the rest must not be applied without it.
	dropped := Transact()
	dropped.PutRev("state", []byte("{}"), 0)
	dropped.PutRev("data", make([]byte, KVValueSizeMax), 0)
	require.False(t, dropped.FitsAtomic())
	ok, err := dropped.ApplyAtomic()
	require.Error(t, err)
	require.False(t, ok)

	// Each value fits, but base64 makes the request too large.
	big := Transact()
	big.PutRev("a", make([]byte, 200*1024), 0)
	big.PutRev("b", make([]byte, 200*1024), 0)
	require.False(t, big.FitsAtomic())
}
