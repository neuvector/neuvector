package cache

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/neuvector/neuvector/controller/common"
	"github.com/neuvector/neuvector/share"
	"github.com/neuvector/neuvector/share/cluster"
	"github.com/neuvector/neuvector/share/utils"
)

// User change auditing at the cluster store (datastore) layer.
//
// Changes made through the REST API are already visible as "RESTful.Write" events, but a user
// record written straight into the cluster store (for example with the consul CLI, as in the
// documented admin password reset procedure) goes through no NeuVector code path and so produced
// no event at all. This tracker watches the user store itself, so the events are raised no matter
// which writer changed the record.
//
// Only security-relevant properties are compared: existence, role and permissions, and the
// password hash. Fields that change on every login (last_login_at, login_count,
// failed_login_count, block_login_since, accepted_alerts) are deliberately ignored.
// Password hashes are never copied into an event, and only a truncated SHA-256 digest of the
// stored hash is kept, to detect a change.
//
// Durability. Events are raised by the leader only. What the leader has reported is recorded in
// the cluster store (state/user_audit) so that it survives a change of leader:
//
//   - A controller that becomes the leader first compares the users in the store with that record
//     and reports every difference. A change made while there was no leader (or while the previous
//     leader was going away, or while no controller was running) is therefore reported by the next
//     leader instead of being lost. Such an event says that the change was found at that point and
//     was made earlier.
//   - From then on the leader reports each change seen by the store watcher, and records it after
//     the events have been written to the event queue store. The record is only ever behind, never
//     ahead, of what was reported: if the leader dies in between, the next leader reports the
//     change again rather than not at all (at-least-once).
//   - Followers do nothing. They keep no state that could drift from what was reported.
//
// What is reported is the difference between two states, so a change that is made and undone
// entirely within one leaderless period (for example a user created and deleted again) leaves
// nothing to report.
//
// The record is not a defence against someone who can write the cluster store: they could update
// it too. This is detection, not prevention.

// userAuditDigest is a truncated SHA-256: enough to notice a change, short enough to keep the
// stored record small. It is not used for anything that needs collision resistance. The input
// is a stored password hash or an authorization attribute, never a password: the digest is a
// change-detection fingerprint, not password storage. Hence the suppression on userAuditSum.
type userAuditDigest [16]byte

func (d userAuditDigest) MarshalText() ([]byte, error) {
	return []byte(hex.EncodeToString(d[:])), nil
}

func (d *userAuditDigest) UnmarshalText(b []byte) error {
	raw, err := hex.DecodeString(string(b))
	if err != nil {
		return err
	}
	if len(raw) != len(d) {
		return fmt.Errorf("unexpected digest length %d", len(raw))
	}
	copy(d[:], raw)
	return nil
}

func userAuditSum(b []byte) userAuditDigest {
	// The digested value is a stored password hash (already salted and iterated) or an
	// authorization attribute: an opaque fingerprint for change detection, not a password
	// being prepared for storage or comparison.
	// codeql[go/weak-sensitive-data-hashing]
	s := sha256.Sum256(b)
	var d userAuditDigest
	copy(d[:], s[:])
	return d
}

func digestJSON(v any) userAuditDigest {
	b, err := json.Marshal(v)
	if err != nil {
		// cannot happen for the plain types used here; a zero digest is still comparable
		log.WithError(err).Warn("failed to marshal user attribute for audit")
		return userAuditDigest{}
	}
	return userAuditSum(b)
}

type userAuditState struct {
	Role         string          `json:"role,omitempty"`
	RoleDomains  userAuditDigest `json:"rd"` // namespace role assignments (sorted)
	ExtraPermits userAuditDigest `json:"ep"` // extra permissions (Rancher SSO)
	PwdDigest    userAuditDigest `json:"pw"` // stored password hash
	PwdSalted    bool            `json:"salted,omitempty"`
	PwdResetTime time.Time       `json:"reset"`
	Server       string          `json:"server,omitempty"`
}

func newUserAuditState(u *share.CLUSUser) userAuditState {
	// Namespace role assignments: role -> namespaces. Sort copies so that a re-ordered but
	// otherwise identical record is not reported as a change.
	roleDomains := make(map[string][]string, len(u.RoleDomains))
	for role, domains := range u.RoleDomains {
		d := append([]string(nil), domains...)
		sort.Strings(d)
		roleDomains[role] = d
	}

	// Extra permissions are only set for Rancher SSO users. json.Marshal orders map keys.
	extraDomains := make([]string, 0, len(u.ExtraPermitsDomains))
	for _, p := range u.ExtraPermitsDomains {
		d := append([]string(nil), p.Domains...)
		sort.Strings(d)
		sum := digestJSON(share.CLUSPermitsAssigned{Permits: p.Permits, Domains: d})
		extraDomains = append(extraDomains, hex.EncodeToString(sum[:]))
	}
	sort.Strings(extraDomains)
	extra := struct {
		Global  share.NvPermissions
		Domains []string
		Remote  *share.CLUSRemoteRolePermits
	}{u.ExtraPermits, extraDomains, u.RemoteRolePermits}

	return userAuditState{
		Role:         u.Role,
		RoleDomains:  digestJSON(roleDomains),
		ExtraPermits: digestJSON(extra),
		PwdDigest:    userAuditSum([]byte(u.PasswordHash)),
		PwdSalted:    common.IsSaltedPasswordHash(u.PasswordHash),
		PwdResetTime: u.PwdResetTime,
		Server:       u.Server,
	}
}

func userAuditSource(server string) string {
	if server == "" {
		return "local"
	}
	return "server " + server
}

func userAuditKey2Name(key string) string {
	name := strings.TrimPrefix(key, share.CLUSConfigUserStore)
	if unescaped, err := url.QueryUnescape(name); err == nil {
		return unescaped
	}
	return name
}

// --- what has been reported, as stored in the cluster store

const userAuditSnapshotVersion = 1

type userAuditSnapshot struct {
	Version int                       `json:"v"`
	SavedAt time.Time                 `json:"saved_at"`
	Users   map[string]userAuditState `json:"users"`
}

func encodeUserAuditSnapshot(users map[string]userAuditState, now time.Time) ([]byte, error) {
	b, err := json.Marshal(userAuditSnapshot{Version: userAuditSnapshotVersion, SavedAt: now.UTC(), Users: users})
	if err != nil {
		return nil, err
	}
	return utils.GzipBytes(b), nil
}

func decodeUserAuditSnapshot(raw []byte) (map[string]userAuditState, error) {
	b := utils.GunzipBytes(raw)
	if b == nil {
		return nil, errors.New("not a gzip stream")
	}
	var s userAuditSnapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	if s.Version != userAuditSnapshotVersion {
		return nil, fmt.Errorf("unsupported version %d", s.Version)
	}
	if s.Users == nil {
		s.Users = make(map[string]userAuditState)
	}
	return s.Users, nil
}

// --- the cluster store, behind an interface so that the tracker can be tested without one

type userAuditCurrentUser struct {
	state userAuditState
	rev   uint64
}

var (
	errUserAuditConflict  = errors.New("user audit record was changed by another writer")
	errUserAuditStaleTerm = errors.New("leadership changed")
)

type userAuditStore interface {
	// load returns the stored record, or nil if there is none.
	load() ([]byte, error)
	// save replaces the record if it is still prev (nil: must not exist); otherwise it returns
	// errUserAuditConflict.
	save(data, prev []byte) error
	// current returns the users in the store. A record that cannot be parsed is not an
	// error: it is listed in unparsable, so that it is not mistaken for a deleted user. A read
	// error is returned as an error: an empty map must never mean "could not read".
	current() (users map[string]userAuditCurrentUser, unparsable map[string]bool, err error)
	// userRev returns the current revision of a single user in the store, or ErrKeyNotFound.
	userRev(name string) (uint64, error)
}

// clusterUserAuditStore is the real store. The three calls it makes are fields so that its
// compare-and-swap logic can be tested without a cluster.
type clusterUserAuditStore struct {
	getRev    func(key string) ([]byte, uint64, error)
	putRev    func(key string, value []byte, rev uint64) error
	storeKeys func(store string) ([]string, error)
}

func newClusterUserAuditStore() clusterUserAuditStore {
	return clusterUserAuditStore{getRev: cluster.GetRev, putRev: cluster.PutBinaryRev, storeKeys: cluster.GetStoreKeys}
}

func (s clusterUserAuditStore) load() ([]byte, error) {
	v, _, err := s.getRev(share.CLUSUserAuditKey)
	if errors.Is(err, cluster.ErrKeyNotFound) {
		return nil, nil
	}
	return v, err
}

func (s clusterUserAuditStore) save(data, prev []byte) error {
	cur, rev, err := s.getRev(share.CLUSUserAuditKey)
	switch {
	case errors.Is(err, cluster.ErrKeyNotFound):
		if prev != nil {
			return errUserAuditConflict
		}
		rev = 0 // create only
	case err != nil:
		return err
	case prev == nil || !bytes.Equal(cur, prev):
		return errUserAuditConflict
	}
	if err := s.putRev(share.CLUSUserAuditKey, data, rev); err != nil {
		if errors.Is(err, cluster.ErrPutCAS) {
			return errUserAuditConflict
		}
		return err
	}
	return nil
}

func (s clusterUserAuditStore) current() (map[string]userAuditCurrentUser, map[string]bool, error) {
	users := make(map[string]userAuditCurrentUser)
	unparsable := make(map[string]bool)

	keys, err := s.storeKeys(share.CLUSConfigUserStore)
	if err != nil {
		if errors.Is(err, cluster.ErrEmptyStore) {
			return users, unparsable, nil
		}
		return nil, nil, err
	}
	for _, key := range keys {
		name := userAuditKey2Name(key)
		if name == "" {
			continue
		}
		value, rev, err := s.getRev(key)
		if errors.Is(err, cluster.ErrKeyNotFound) {
			continue // deleted while we were listing
		} else if err != nil {
			return nil, nil, err
		}
		var u share.CLUSUser
		if err := json.Unmarshal(value, &u); err != nil {
			log.WithFields(log.Fields{"user": name, "error": err}).Warn("failed to unmarshal user for audit")
			unparsable[name] = true
			continue
		}
		users[name] = userAuditCurrentUser{state: newUserAuditState(&u), rev: rev}
	}
	return users, unparsable, nil
}

func (s clusterUserAuditStore) userRev(name string) (uint64, error) {
	_, rev, err := s.getRev(share.CLUSUserKey(url.QueryEscape(name)))
	return rev, err
}

// --- events

type userAuditEvent struct {
	ev  share.TLogEvent
	msg string
}

// Appended to events found by comparing with the record rather than seen as they happened.
const userAuditLateNote = " (found when this controller became the leader; the change was made earlier, at an unknown time)"

func userAuditRole(role string) string {
	if role == "" {
		return "none"
	}
	return role
}

func userAuditAuthzChanges(prev, cur *userAuditState) []string {
	var changes []string
	if prev.Role != cur.Role {
		changes = append(changes, fmt.Sprintf("role %s -> %s", userAuditRole(prev.Role), userAuditRole(cur.Role)))
	}
	if prev.RoleDomains != cur.RoleDomains {
		changes = append(changes, "namespace roles changed")
	}
	if prev.ExtraPermits != cur.ExtraPermits {
		changes = append(changes, "extra permissions changed")
	}
	return changes
}

// A user whose stored hash is the old unsalted form is re-hashed to the salted form by the next
// successful login, without a new pwd_reset_time. Say so, so that this expected one-time change
// can be told apart from an out-of-band overwrite. The event is still raised.
func userAuditPwdNote(prev, cur *userAuditState) string {
	switch {
	case !prev.PwdSalted && cur.PwdSalted && prev.PwdResetTime.Equal(cur.PwdResetTime):
		return " (re-hashed from the unsalted to the salted form, password reset time unchanged)"
	case !cur.PwdSalted:
		return " (the stored hash is the unsalted form)"
	}
	return ""
}

// userAuditCompare returns the events for one user going from prev (if known) to cur.
func userAuditCompare(name string, prev userAuditState, known bool, cur userAuditState, late bool) []userAuditEvent {
	note := ""
	if late {
		note = userAuditLateNote
	}
	if !known {
		return []userAuditEvent{{share.CLUSEvAuthUserCreated,
			fmt.Sprintf("User %q was created (role: %s, source: %s)%s", name, userAuditRole(cur.Role), userAuditSource(cur.Server), note)}}
	}

	var evs []userAuditEvent
	if changes := userAuditAuthzChanges(&prev, &cur); len(changes) > 0 {
		evs = append(evs, userAuditEvent{share.CLUSEvAuthUserRoleChanged,
			fmt.Sprintf("User %q role or permissions changed: %s%s", name, strings.Join(changes, "; "), note)})
	}
	if prev.PwdDigest != cur.PwdDigest {
		evs = append(evs, userAuditEvent{share.CLUSEvAuthUserPwdChanged,
			fmt.Sprintf("User %q password hash changed%s%s", name, userAuditPwdNote(&prev, &cur), note)})
	}
	return evs
}

func userAuditDeleted(name string, prev userAuditState, late bool) userAuditEvent {
	note := ""
	if late {
		note = userAuditLateNote
	}
	return userAuditEvent{share.CLUSEvAuthUserDeleted,
		fmt.Sprintf("User %q was deleted (role: %s, source: %s)%s", name, userAuditRole(prev.Role), userAuditSource(prev.Server), note)}
}

// userAuditDiff compares the reported users with the users now in the store.
func userAuditDiff(reported map[string]userAuditState, cur map[string]userAuditState, unparsable map[string]bool) []userAuditEvent {
	names := make([]string, 0, len(reported)+len(cur))
	seen := make(map[string]bool, len(reported)+len(cur))
	for n := range reported {
		names = append(names, n)
		seen[n] = true
	}
	for n := range cur {
		if !seen[n] {
			names = append(names, n)
		}
	}
	sort.Strings(names)

	var evs []userAuditEvent
	for _, name := range names {
		prev, known := reported[name]
		now, exists := cur[name]
		switch {
		case exists:
			evs = append(evs, userAuditCompare(name, prev, known, now, true)...)
		case known && !unparsable[name]:
			evs = append(evs, userAuditDeleted(name, prev, true))
		}
	}
	return evs
}

// --- the tracker

// userAuditEmitFunc raises an audit event. A non-nil error means the event did not make it
// into the event queue: the tracker retries it, and the record of what has been reported
// waits for it, so the record never gets ahead of the events.
type userAuditEmitFunc func(ev share.TLogEvent, msg string) error

type userAuditPending struct {
	nType cluster.ClusterNotifyType
	value []byte
	idx   uint64
}

type userAuditTracker struct {
	store userAuditStore
	emit  userAuditEmitFunc
	flush func() error // makes the events raised so far durable
	now   func() time.Time

	saveDelay  time.Duration // how long to batch changes before recording them; < 0: never (tests)
	retryDelay time.Duration

	mutex      sync.Mutex
	term       uint64 // incremented every time this controller becomes the leader
	leader     bool   // this controller is the leader
	active     bool   // leader, and compared with the record: changes are reported
	reported   map[string]userAuditState
	modIdx     map[string]uint64 // newest store revision seen per user; ignores stale callbacks
	pending    map[string]userAuditPending
	savedRaw   []byte // what is in the cluster store
	ver        uint64 // incremented when reported changes in a way that must be recorded
	dirty      bool
	saveTimer  *time.Timer
	emitTimer  *time.Timer      // retries the events that could not be queued
	failed     []userAuditEvent // events that could not be queued; the record waits for them
	persistOff bool             // the record does not fit in the store; reporting continues without it
}

func newUserAuditTracker(store userAuditStore, emit userAuditEmitFunc, flush func() error) *userAuditTracker {
	return &userAuditTracker{
		store:      store,
		emit:       emit,
		flush:      flush,
		now:        time.Now,
		saveDelay:  time.Second,
		retryDelay: 5 * time.Second,
		reported:   make(map[string]userAuditState),
		modIdx:     make(map[string]uint64),
		pending:    make(map[string]userAuditPending),
	}
}

// beginTerm marks this controller as the leader and returns the term to reconcile for.
func (t *userAuditTracker) beginTerm() uint64 {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	t.term++
	t.leader = true
	t.persistOff = false
	t.deactivateLocked()
	// Events that could not be queued in the previous term are dropped here: the record was
	// never advanced past them, so the reconciliation re-derives them.
	t.failed = nil
	return t.term
}

func (t *userAuditTracker) becomeLeader() {
	term := t.beginTerm()
	go t.reconcileUntilDone(term)
}

// loseLeader stops reporting. What was reported but not recorded yet is recorded in the
// background, so that the next leader does not report it again.
func (t *userAuditTracker) loseLeader() {
	t.mutex.Lock()
	need, term := t.active && t.dirty, t.term
	t.leader = false
	t.deactivateLocked()
	t.mutex.Unlock()

	if need {
		go t.persistQuietly(term, false)
	}
}

func (t *userAuditTracker) deactivateLocked() {
	t.active = false
	t.pending = make(map[string]userAuditPending)
	if t.saveTimer != nil {
		t.saveTimer.Stop()
		t.saveTimer = nil
	}
	if t.emitTimer != nil {
		t.emitTimer.Stop()
		t.emitTimer = nil
	}
	// t.failed is deliberately kept: persistFor holds the record back until those events are
	// queued, and beginTerm drops them for the next term to re-derive. Clearing them here
	// would let a persist that runs after this one advance the record and lose them.
}

// shutdown records what has been reported, if that has not happened yet.
func (t *userAuditTracker) shutdown() {
	t.mutex.Lock()
	need, term := t.active && t.dirty, t.term
	t.mutex.Unlock()
	if need {
		t.persistQuietly(term, false)
	}
}

func (t *userAuditTracker) reconcileUntilDone(term uint64) {
	for {
		err := t.reconcile(term)
		if err == nil || errors.Is(err, errUserAuditStaleTerm) {
			return
		}
		log.WithError(err).Warn("user audit: could not compare users with the last report, will retry")
		time.Sleep(t.retryDelay)
	}
}

// reconcile compares the users in the store with what was last reported, reports the difference,
// and starts reporting live changes.
func (t *userAuditTracker) reconcile(term uint64) error {
	for attempt := 0; attempt < 3; attempt++ {
		err := t.reconcileOnce(term)
		if !errors.Is(err, errUserAuditConflict) {
			return err
		}
	}
	return errUserAuditConflict
}

func (t *userAuditTracker) staleLocked(term uint64) bool {
	return t.term != term || !t.leader
}

// reconcileOnce does the store I/O without holding the lock, so that a slow store cannot hold up
// a change of leadership.
func (t *userAuditTracker) reconcileOnce(term uint64) error {
	t.mutex.Lock()
	stale := t.staleLocked(term)
	t.mutex.Unlock()
	if stale {
		return errUserAuditStaleTerm
	}

	raw, err := t.store.load()
	if err != nil {
		return err
	}
	users, unparsable, err := t.store.current()
	if err != nil {
		return err
	}

	var (
		last    map[string]userAuditState
		corrupt bool
	)
	if raw != nil {
		if last, err = decodeUserAuditSnapshot(raw); err != nil {
			log.WithError(err).Warn("user audit: the last report cannot be read, starting from the current users")
			corrupt = true
		}
	}
	absent := raw == nil || corrupt

	cur := make(map[string]userAuditState, len(users))
	for name, u := range users {
		cur[name] = u.state
	}

	var evs []userAuditEvent
	if !absent {
		evs = userAuditDiff(last, cur, unparsable)
		// A user that cannot be parsed keeps its last reported state.
		for name := range unparsable {
			if prev, ok := last[name]; ok {
				cur[name] = prev
			}
		}
	}

	t.mutex.Lock()
	defer t.mutex.Unlock()
	if t.staleLocked(term) {
		return errUserAuditStaleTerm
	}

	t.reported = cur
	t.modIdx = make(map[string]uint64, len(users))
	for name, u := range users {
		t.modIdx[name] = u.rev
	}
	t.savedRaw = raw
	t.dirty = false
	t.emitLocked(evs)
	if absent {
		log.WithFields(log.Fields{"users": len(cur)}).Info("user audit: baseline of the current users created")
		t.markDirtyLocked()
	} else if len(evs) > 0 {
		log.WithFields(log.Fields{"events": len(evs)}).Info("user audit: reported user changes found since the last report")
	}
	t.active = true

	// Changes seen while this was in progress; stale ones are filtered by their revision.
	// If a pending add/modify refers to a user that was absent during current(), verify that the
	// user still exists in the store before applying it, so a user deleted before current()
	// does not produce a false User.Created event.
	pending := t.pending
	t.pending = make(map[string]userAuditPending)

	// Identify pending creates/modifications for users not found in current() to check outside the lock.
	var toCheck []string
	for name, p := range pending {
		if (p.nType == cluster.ClusterNotifyAdd || p.nType == cluster.ClusterNotifyModify) && users[name].rev == 0 {
			toCheck = append(toCheck, name)
		}
	}

	var absentDeleted map[string]bool
	if len(toCheck) > 0 {
		t.mutex.Unlock()
		absentDeleted = make(map[string]bool)
		for _, name := range toCheck {
			if _, err := t.store.userRev(name); errors.Is(err, cluster.ErrKeyNotFound) {
				absentDeleted[name] = true
			}
		}
		t.mutex.Lock()
		if t.staleLocked(term) {
			return errUserAuditStaleTerm
		}
	}

	for name, p := range pending {
		if absentDeleted[name] {
			continue
		}
		t.applyLocked(p.nType, name, p.value, p.idx)
	}
	return nil
}

// update is called by the store watcher for every change under the user store.
func (t *userAuditTracker) update(nType cluster.ClusterNotifyType, key string, value []byte, idx uint64) {
	name := userAuditKey2Name(key)
	if name == "" {
		return
	}

	t.mutex.Lock()
	defer t.mutex.Unlock()

	if !t.leader {
		return
	}
	if !t.active {
		// Being compared with the record: hold on to the newest change per user.
		t.pending[name] = userAuditPending{nType, append([]byte(nil), value...), idx}
		return
	}
	t.applyLocked(nType, name, value, idx)
}

func (t *userAuditTracker) applyLocked(nType cluster.ClusterNotifyType, name string, value []byte, idx uint64) {
	switch nType {
	case cluster.ClusterNotifyAdd, cluster.ClusterNotifyModify:
		var u share.CLUSUser
		if err := json.Unmarshal(value, &u); err != nil {
			// Kept as-is, so a later valid record is compared with the last good one.
			log.WithFields(log.Fields{"user": name, "error": err}).Warn("failed to unmarshal user for audit")
			return
		}
		if idx != 0 {
			if last, ok := t.modIdx[name]; ok && idx <= last {
				return // older than what has been seen: delivered late
			}
			t.modIdx[name] = idx
		}
		cur := newUserAuditState(&u)
		prev, known := t.reported[name]
		t.reported[name] = cur
		t.emitLocked(userAuditCompare(name, prev, known, cur, false))

	case cluster.ClusterNotifyDelete:
		prev, known := t.reported[name]
		if !known {
			return
		}
		if idx != 0 {
			if last, ok := t.modIdx[name]; ok && idx < last {
				return // the user was re-created after this value: the deletion was delivered late
			}
			t.modIdx[name] = idx
		}
		delete(t.reported, name) // modIdx is kept: it keeps a late older update from re-creating the user
		t.emitLocked([]userAuditEvent{userAuditDeleted(name, prev, false)})
	}
}

// emitLocked raises the events and marks the change recordable. An event that could not be
// queued is kept back and retried: the record must never get ahead of the events, so the
// recording waits until every event is in the queue.
func (t *userAuditTracker) emitLocked(evs []userAuditEvent) {
	var failed []userAuditEvent
	for _, e := range evs {
		if err := t.emit(e.ev, e.msg); err != nil {
			log.WithFields(log.Fields{"event": e.ev, "error": err}).
				Warn("user audit: failed to raise event, will retry before recording the change")
			failed = append(failed, e)
		}
	}
	if len(failed) > 0 {
		t.failed = append(t.failed, failed...)
	}
	if len(evs) == 0 {
		return
	}
	if len(t.failed) > 0 {
		t.scheduleEmitRetry()
		return
	}
	t.markDirtyLocked()
}

// scheduleEmitRetry retries the events that could not be queued. Until they are queued, the
// record does not advance, so a change of leader re-derives them instead of losing them.
func (t *userAuditTracker) scheduleEmitRetry() {
	if t.emitTimer != nil || !t.leader {
		return
	}
	term := t.term
	t.emitTimer = time.AfterFunc(t.retryDelay, func() {
		t.mutex.Lock()
		if t.term == term {
			t.emitTimer = nil
		}
		t.mutex.Unlock()
		t.retryEmissions(term)
	})
}

func (t *userAuditTracker) retryEmissions(term uint64) {
	t.mutex.Lock()
	if t.staleLocked(term) || len(t.failed) == 0 {
		t.mutex.Unlock()
		return
	}
	var still []userAuditEvent
	for _, e := range t.failed {
		if err := t.emit(e.ev, e.msg); err != nil {
			still = append(still, e)
		}
	}
	t.failed = still
	if len(still) == 0 {
		// Everything is queued: the change can be recorded now.
		t.markDirtyLocked()
		t.mutex.Unlock()
		return
	}
	t.mutex.Unlock()
	t.scheduleEmitRetry()
}

func (t *userAuditTracker) markDirtyLocked() {
	t.ver++
	t.dirty = true
	t.scheduleLocked(t.saveDelay)
}

func (t *userAuditTracker) scheduleLocked(d time.Duration) {
	if d < 0 || t.saveTimer != nil || !t.leader {
		return
	}
	term := t.term
	t.saveTimer = time.AfterFunc(d, func() {
		t.mutex.Lock()
		if t.term == term {
			t.saveTimer = nil
		}
		t.mutex.Unlock()
		t.persistQuietly(term, true)
	})
}

// persistQuietly is for callers that can do nothing with a failure: persistFor has already logged
// it and, for the timer, scheduled the retry.
func (t *userAuditTracker) persistQuietly(term uint64, retry bool) {
	if err := t.persistFor(term, retry); err != nil {
		log.WithError(err).Debug("user audit: the record of reported users was not written")
	}
}

// persistFor writes the record of what has been reported. The events it covers are made durable
// first: the record must never be ahead of them. It also runs for a controller that has just
// stopped being the leader, so it only checks that no newer term has started.
func (t *userAuditTracker) persistFor(term uint64, retry bool) error {
	t.mutex.Lock()
	if t.term != term || t.persistOff || len(t.failed) > 0 {
		// Events that could not be queued hold the record back: raising them is retried, and
		// the recording happens once they are all in the queue.
		t.mutex.Unlock()
		return nil
	}
	users := make(map[string]userAuditState, len(t.reported))
	for n, s := range t.reported {
		users[n] = s
	}
	prev, ver := t.savedRaw, t.ver
	t.mutex.Unlock()

	if t.flush != nil {
		if err := t.flush(); err != nil {
			// The events are not durable yet: the record must not get ahead of them. Keep the
			// record as it is, and retry once the events can be flushed.
			log.WithError(err).Warn("user audit: the record of reported users was not written, the events are not durable yet")
			if retry {
				t.scheduleLocked(t.retryDelay)
			}
			return err
		}
	}
	data, err := encodeUserAuditSnapshot(users, t.now())
	if err == nil && len(data) >= cluster.KVValueSizeMax*9/10 {
		t.mutex.Lock()
		t.persistOff = true
		t.mutex.Unlock()
		log.WithFields(log.Fields{"users": len(users), "size": len(data)}).
			Error("user audit: the record of reported users is too large for the cluster store; changes are still reported, but are not remembered across a change of leader")
		return nil
	}
	if err == nil {
		err = t.store.save(data, prev)
	}

	t.mutex.Lock()
	defer t.mutex.Unlock()
	if t.term != term {
		return nil
	}
	switch {
	case err == nil:
		t.savedRaw = data
		// A change that came in while this was being written has made ver move on, and has
		// scheduled its own recording: the record stays out of date until that one is done.
		if t.ver == ver {
			t.dirty = false
		}
		return nil

	case errors.Is(err, errUserAuditConflict):
		// Someone else has written the record: compare again with what they wrote.
		log.Warn("user audit: the record of reported users was changed by another writer, comparing again")
		t.deactivateLocked()
		go t.reconcileUntilDone(term)
		return err

	default:
		log.WithError(err).Warn("user audit: could not record the reported users, will retry")
		if retry {
			t.scheduleLocked(t.retryDelay)
		}
		return err
	}
}

// --- wiring

var userAudit = newUserAuditTracker(newClusterUserAuditStore(),
	func(ev share.TLogEvent, msg string) error {
		return CacheEvent(ev, msg)
	},
	func() error {
		if cctx == nil || cctx.EvQueue == nil {
			return nil
		}
		if err := cctx.EvQueue.Flush(); err != nil {
			log.WithError(err).Warn("user audit: failed to flush the event queue")
			return err
		}
		return nil
	})

// userAuditConfigUpdate is called from the config store watcher for every key under the user store.
func userAuditConfigUpdate(nType cluster.ClusterNotifyType, key string, value []byte, modifyIdx uint64) {
	userAudit.update(nType, key, value, modifyIdx)
}

// userAuditLeadChange is called when the leader changes (see LeadChangeNotify).
func userAuditLeadChange(isLeader bool) {
	if isLeader {
		userAudit.becomeLeader()
	} else {
		userAudit.loseLeader()
	}
}

// UserAuditInit starts the user change audit on a controller that is already the leader when it
// starts (a controller that becomes the leader later is handled by LeadChangeNotify). Call it
// before the store watcher is registered.
func UserAuditInit() {
	if isLeader() {
		userAudit.becomeLeader()
	}
}

// UserAuditShutdown records what has been reported before the controller exits.
func UserAuditShutdown() {
	userAudit.shutdown()
}
