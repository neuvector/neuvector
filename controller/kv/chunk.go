package kv

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/neuvector/neuvector/share/cluster"
	"github.com/neuvector/neuvector/share/utils"
)

// Scan reports can exceed Consul's per-value limit (cluster.KVValueSizeMax,
// 512 KB). A report is stored at its data key D in one of two layouts:
//
//   - Reports that fit in one transaction with their summary keep the legacy
//     layout: the raw gzip blob at D, so older controllers can still read them.
//   - Larger reports are split into chunks under D/<gen>/<i>, and a small pointer
//     ({"g":"<gen>","n":<count>}) is published at D after all chunks are written.
//     Readers follow the pointer, so they never see a partial chunk set.
//
// The value at D and the image's summary are published in one transaction.
// Readers tell the layouts apart by the gzip magic bytes (0x1f 0x8b).
//
// <gen> is "<unix seconds>-<random hex>". After a successful write, chunks of the
// replaced generation are deleted, and so are generations older than
// reportOrphanAge that the pointer doesn't use. Younger unreferenced generations
// are kept, because they may belong to another save of the same image that has
// not published its pointer yet.

// reportOrphanAge is how old an unreferenced generation must be before cleanup
// deletes it. No save takes this long.
const reportOrphanAge = time.Hour

// Indirection points for the low-level KV primitives and the clock, overridden in
// unit tests (the share/cluster driver has no in-memory test implementation).
var (
	kvPutBinary    = cluster.PutBinary
	kvPut          = cluster.Put
	kvPutRev       = cluster.PutRev
	kvGet          = cluster.Get
	kvGetRev       = cluster.GetRev
	kvPutBinaryRev = cluster.PutBinaryRev
	kvGetStoreKeys = cluster.GetStoreKeys
	kvDelete       = cluster.Delete
	kvDeleteTree   = cluster.DeleteTree
	kvDeleteImage  = deleteImageKeys
	kvPublishPair  = func(p reportPair) (bool, error) { return p.txn().ApplyAtomic() }
	reportNow      = time.Now
)

// reportManifest is the pointer stored at the data key when a report is chunked.
// Its leading '{' distinguishes it from a gzip blob.
type reportManifest struct {
	Gen    string `json:"g"`
	Chunks int    `json:"n"`
}

func isGzip(b []byte) bool {
	return len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b
}

func newReportGen() (string, error) {
	id, err := utils.GetRandomID(8, "")
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d-%s", reportNow().Unix(), id), nil
}

// reportGenTime returns when a generation was created, or false if the name has
// no timestamp.
func reportGenTime(gen string) (time.Time, bool) {
	ts, _, ok := strings.Cut(gen, "-")
	if !ok {
		return time.Time{}, false
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	return time.Unix(sec, 0), true
}

func reportGenPrefix(key, gen string) string {
	return key + "/" + gen + "/"
}

func parseReportManifest(b []byte) (*reportManifest, error) {
	var man reportManifest
	if err := json.Unmarshal(b, &man); err != nil {
		return nil, fmt.Errorf("invalid report pointer: %w", err)
	}
	if man.Gen == "" || strings.Contains(man.Gen, "/") || man.Chunks <= 0 {
		return nil, fmt.Errorf("invalid report pointer: %q", b)
	}
	return &man, nil
}

// currentReportGen returns the generation the pointer at key uses ("" if the key
// is missing, holds a single value, or holds a bad pointer) and the key's
// revision (0 if missing). A read error is returned, not treated as "no pointer".
func currentReportGen(key string) (string, uint64, error) {
	base, rev, err := kvGetRev(key)
	if errors.Is(err, cluster.ErrKeyNotFound) {
		return "", 0, nil
	} else if err != nil {
		return "", 0, err
	}
	if len(base) == 0 || isGzip(base) {
		return "", rev, nil
	}
	man, err := parseReportManifest(base)
	if err != nil {
		return "", rev, nil
	}
	return man.Gen, rev, nil
}

// reportPair is the summary and report root of one image, published together.
// The revisions are the ones read before the save staged anything.
type reportPair struct {
	stateKey, dataKey string
	sum, root         []byte
	sumRev, dataRev   uint64
	lock              cluster.LockInterface // checked when not nil
}

func (p reportPair) txn() *cluster.ClusterTransact {
	txn := cluster.Transact()
	if p.lock != nil {
		txn.CheckLock(p.lock)
	}
	txn.PutRev(p.stateKey, p.sum, p.sumRev)
	txn.PutRev(p.dataKey, p.root, p.dataRev)
	return txn
}

// ErrScanReportSuperseded is returned when another save changed the image's
// summary or report during this one, or the save's lock was lost. The stored
// pair is left in place.
var ErrScanReportSuperseded = errors.New("scan summary was changed by another save")

var errReportPairTooBig = errors.New("scan summary is too large to publish with its report")

// reportSaveBackoff is the sleep between attempts to save a report and its
// summary; len+1 attempts in total. The registry caller holds its state lock,
// so it stays short.
var reportSaveBackoff = []time.Duration{time.Second, 2 * time.Second}

// reportSleep is overridden in unit tests.
var reportSleep = time.Sleep

// reportSave publishes one image's summary and gzipped report.
type reportSave struct {
	reportPair
	gz          []byte
	prevGen     string // generation the stored pointer used when the save began
	expectedRev *uint64
	started     bool     // the revisions are read
	tried       [][]byte // roots this save tried to publish
}

// putReportPair publishes sum at stateKey and the gzipped report gz at dataKey
// in one transaction, so readers see the previous pair or this one, never a
// mix. Every attempt checks the revisions read before the first one, and the
// lock when not nil: a save never overwrites a pair it didn't start from.
func putReportPair(stateKey, dataKey string, sum, gz []byte, lock cluster.LockInterface, rev *uint64) error {
	s := reportSave{reportPair: reportPair{stateKey: stateKey, dataKey: dataKey, sum: sum, lock: lock}, gz: gz, expectedRev: rev}
	for i := 0; ; i++ {
		err := s.attempt()
		if err == nil || errors.Is(err, ErrScanReportSuperseded) || errors.Is(err, errReportPairTooBig) || i >= len(reportSaveBackoff) {
			return err
		}
		log.WithFields(log.Fields{"key": dataKey, "attempt": i + 1, "error": err}).Warn("failed to store scan report, retrying")
		reportSleep(reportSaveBackoff[i])
	}
}

func (s *reportSave) attempt() error {
	if !s.started {
		_, sumRev, err := kvGetRev(s.stateKey)
		if err != nil && !errors.Is(err, cluster.ErrKeyNotFound) {
			return fmt.Errorf("failed to read scan summary: %w", err)
		}
		if s.expectedRev != nil && sumRev != *s.expectedRev {
			return ErrScanReportSuperseded
		}
		prevGen, dataRev, err := currentReportGen(s.dataKey)
		if err != nil {
			return fmt.Errorf("failed to read report pointer: %w", err)
		}
		s.sumRev, s.dataRev, s.prevGen, s.started = sumRev, dataRev, prevGen, true
	}

	p := s.reportPair
	p.root = s.gz
	var gen string
	if len(s.gz) >= cluster.KVValueSizeMax || !p.txn().FitsAtomic() {
		var err error
		if gen, err = newReportGen(); err != nil {
			return fmt.Errorf("failed to generate report generation id: %w", err)
		}
		n, err := writeReportChunks(s.dataKey, gen, s.gz)
		if err == nil {
			p.root, err = json.Marshal(reportManifest{Gen: gen, Chunks: n})
		}
		if err == nil && !p.txn().FitsAtomic() {
			err = errReportPairTooBig
		}
		if err != nil {
			// Nothing was sent that refers to these chunks.
			s.dropGen(gen)
			return err
		}
	}
	s.tried = append(s.tried, p.root)

	ok, err := kvPublishPair(p)
	if err == nil && ok {
		cleanupReport(s.dataKey, gen, s.prevGen)
		return nil
	}
	// A rejection can follow a commit whose response was lost: look for this save's pair.
	pubGen, mine, rerr := s.published()
	if rerr == nil && mine {
		if gen != pubGen {
			// An earlier attempt committed; this one can't anymore.
			s.dropGen(gen)
		}
		cleanupReport(s.dataKey, pubGen, s.prevGen)
		return nil
	}
	if err == nil && rerr == nil {
		s.dropGen(gen)
		return ErrScanReportSuperseded
	}
	// The transaction may still commit: keep its chunks for cleanup (gcReportChildren).
	if err == nil {
		err = rerr
	}
	return fmt.Errorf("failed to publish scan report: %w", err)
}

// published reports whether one of this save's roots is stored, and its generation.
func (s *reportSave) published() (string, bool, error) {
	root, dataRev, err := kvGetRev(s.dataKey)
	if errors.Is(err, cluster.ErrKeyNotFound) {
		return "", false, nil
	} else if err != nil {
		return "", false, err
	}
	if !slices.ContainsFunc(s.tried, func(r []byte) bool { return bytes.Equal(r, root) }) {
		return "", false, nil
	}
	if !isGzip(root) {
		// Only this save created the generation the pointer names.
		man, err := parseReportManifest(root)
		if err != nil {
			return "", false, err
		}
		return man.Gen, true, nil
	}
	// Another save can store the same report bytes: the summary must be this
	// save's, written by the same transaction.
	sum, sumRev, err := kvGetRev(s.stateKey)
	if errors.Is(err, cluster.ErrKeyNotFound) {
		return "", false, nil
	} else if err != nil {
		return "", false, err
	}
	return "", bytes.Equal(sum, s.sum) && sumRev == dataRev, nil
}

// dropGen deletes the chunks of an unpublished generation.
func (s *reportSave) dropGen(gen string) {
	if gen == "" {
		return
	}
	if err := kvDeleteTree(reportGenPrefix(s.dataKey, gen)); err != nil {
		log.WithError(err).WithField("key", s.dataKey).Warn("failed to delete chunks of a failed report write")
	}
}

// cleanupReport runs gcReportChildren after a committed write. A cleanup error
// must not fail the write, which would skip the summary update.
func cleanupReport(key, keepGen, prevGen string) {
	if err := gcReportChildren(key, keepGen, prevGen); err != nil {
		log.WithError(err).WithField("key", key).Warn("failed to clean up stale report chunks")
	}
}

// writeReportChunks splits gz into KV-sized pieces written at key/gen/0..n-1 and
// returns the number of chunks written.
func writeReportChunks(key, gen string, gz []byte) (int, error) {
	prefix := reportGenPrefix(key, gen)
	buffer := bytes.NewBuffer(gz)
	chunk := make([]byte, cluster.KVValueSizeMax-1)
	n := 0
	for {
		c, err := buffer.Read(chunk)
		if c > 0 {
			if werr := kvPutBinary(prefix+strconv.Itoa(n), chunk[:c]); werr != nil {
				return n, werr
			}
			n++
		}
		if err == io.EOF || c == 0 {
			break
		}
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// reportReadBackoff is the sleep between attempts to read a report; len+1
// attempts in total.
var reportReadBackoff = []time.Duration{200 * time.Millisecond, time.Second}

// errReportRead marks a read that may succeed when retried.
var errReportRead = errors.New("failed to read scan report")

// getReport returns the still-gzipped report blob stored at key. A missing key
// returns cluster.ErrKeyNotFound; a bad pointer or a missing chunk returns an
// error, never partial bytes.
//
// A failed read is retried from the pointer: another save may have replaced the
// report and deleted the chunks this read was following, or the KV store may
// be briefly unavailable. The watcher builds an image's cache from this read,
// and nothing reads it again until the summary changes.
func getReport(key string) ([]byte, error) {
	for i := 0; ; i++ {
		data, err := getReportOnce(key)
		if !errors.Is(err, errReportRead) || i >= len(reportReadBackoff) {
			return data, err
		}
		log.WithFields(log.Fields{"key": key, "attempt": i + 1, "error": err}).Warn("retrying scan report read")
		reportSleep(reportReadBackoff[i])
	}
}

func getReportOnce(key string) ([]byte, error) {
	base, err := kvGet(key)
	if errors.Is(err, cluster.ErrKeyNotFound) {
		return nil, err
	} else if err != nil {
		return nil, fmt.Errorf("%w: %w", errReportRead, err)
	}
	if len(base) == 0 || isGzip(base) {
		return base, nil
	}

	man, err := parseReportManifest(base)
	if err != nil {
		return nil, err
	}
	return readReportChunks(reportGenPrefix(key, man.Gen), man.Chunks)
}

// readReportChunks reads prefix0..prefix<count-1> and returns the joined bytes.
func readReportChunks(prefix string, count int) ([]byte, error) {
	var combined bytes.Buffer
	for i := 0; i < count; i++ {
		value, err := kvGet(prefix + strconv.Itoa(i))
		if err != nil {
			// %v: a missing chunk must not look like a missing report.
			return nil, fmt.Errorf("%w: chunk %d: %v", errReportRead, i, err)
		}
		combined.Write(value)
	}
	return combined.Bytes(), nil
}

// deleteImageKeys removes the keys selected for retention in one transaction.
// Never remove the whole image prefix: other saves can stage chunks outside the transaction.
func deleteImageKeys(stateKey string, stateRev uint64, dataKey string, dataRev uint64, gen string, lock cluster.LockInterface) error {
	txn := cluster.Transact()
	if lock != nil {
		txn.CheckLock(lock)
	}
	if stateRev == 0 {
		txn.CheckNotExists(stateKey)
	} else {
		txn.DeleteRev(stateKey, stateRev)
	}
	if dataRev == 0 {
		txn.CheckNotExists(dataKey)
	} else {
		txn.DeleteRev(dataKey, dataRev)
	}
	if gen != "" {
		txn.DeleteTree(reportGenPrefix(dataKey, gen))
	}
	ok, err := txn.ApplyAtomic()
	if err == nil && ok {
		return nil
	}
	// A delete that committed without a response can conflict on the retry.
	// Report success if neither root exists, so disk and federation cleanup run.
	if _, readErr := kvGet(stateKey); errors.Is(readErr, cluster.ErrKeyNotFound) {
		if _, readErr := kvGet(dataKey); errors.Is(readErr, cluster.ErrKeyNotFound) {
			return nil
		}
	}
	if err != nil {
		return err
	}
	return ErrScanReportSuperseded
}

// gcReportChildren deletes chunk generations under key that no reader can need:
// prevGen (the generation this write replaced) and any generation older than
// reportOrphanAge. It never deletes keepGen (this write's generation) or the
// generation the pointer uses now, which another save may have just committed.
func gcReportChildren(key, keepGen, prevGen string) error {
	children, err := kvGetStoreKeys(key + "/")
	if errors.Is(err, cluster.ErrEmptyStore) {
		return nil
	} else if err != nil {
		return err
	}

	// Without the current generation, cleanup can't tell which one is live.
	curGen, _, err := currentReportGen(key)
	if err != nil {
		return err
	}
	now := reportNow()
	seen := make(map[string]bool)
	var firstErr error
	for _, k := range children {
		gen, _, _ := strings.Cut(strings.TrimPrefix(k, key+"/"), "/")
		if gen == "" || seen[gen] {
			continue
		}
		seen[gen] = true
		if gen == keepGen || gen == curGen {
			continue
		}
		stale := gen == prevGen
		if !stale {
			if created, ok := reportGenTime(gen); ok && now.Sub(created) > reportOrphanAge {
				stale = true
			}
		}
		if !stale {
			continue
		}
		if err := kvDeleteTree(reportGenPrefix(key, gen)); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
