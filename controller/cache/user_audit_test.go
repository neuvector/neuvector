package cache

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/neuvector/neuvector/controller/common"
	"github.com/neuvector/neuvector/share"
	"github.com/neuvector/neuvector/share/cluster"
	"github.com/neuvector/neuvector/share/utils"
)

const (
	// the unsalted hash of the default admin password, as written back by the documented reset
	testUnsaltedHash = "c7ad44cbad762a5da0a452f9e854fdc1e0e7a52a38015f23f3eab1d80b931dd472634dfac71cd34ebc35d16ab7fb8a90c81f975113d6c7538dc69dd8de9077ec"
	testSaltedHash   = "s-0102030405060708090a0b0c0d0e0f10-aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
	testSaltedHash2  = "s-ffffffffffffffffffffffffffffffff-00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
)

// --- helpers

type capturedEvent struct {
	ev  share.TLogEvent
	msg string
}

type eventCapture struct {
	mutex  sync.Mutex
	events []capturedEvent
	fail   bool // when set, emit reports a failure and the event is not captured
}

func (c *eventCapture) emit(ev share.TLogEvent, msg string) error {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if c.fail {
		return cluster.ErrQueueFull
	}
	c.events = append(c.events, capturedEvent{ev, msg})
	return nil
}

func (c *eventCapture) take() []capturedEvent {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	evs := c.events
	c.events = nil
	return evs
}

func (c *eventCapture) count() int {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return len(c.events)
}

func testUser(name, role, hash string) *share.CLUSUser {
	return &share.CLUSUser{
		Fullname:     name,
		Username:     name,
		PasswordHash: hash,
		Role:         role,
		RoleDomains:  map[string][]string{},
		PwdResetTime: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		LastLoginAt:  time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
}

func userKey(name string) string {
	return share.CLUSUserKey(url.QueryEscape(name))
}

// store revisions: every call returns a larger number than the one before
var testRevCounter uint64 = 1000

func nextRev() uint64 { return atomic.AddUint64(&testRevCounter, 1) }

// fakeAuditStore is the cluster store as the tracker sees it.
type fakeAuditStore struct {
	mu         sync.Mutex
	snapshot   []byte // the stored record; nil: none
	users      map[string]userAuditCurrentUser
	unparsable map[string]bool
	loadErr    error
	currentErr error
	saveErr    error
	saves      int
	calls      []string

	// onCurrent runs after the users have been read, without the store lock: it stands for
	// changes that happen, and are delivered to the watcher, while the reconcile is under way.
	onCurrent func()
	// onSave runs at the start of a save: it stands for another writer.
	onSave func(s *fakeAuditStore)
}

func newFakeAuditStore() *fakeAuditStore {
	return &fakeAuditStore{users: make(map[string]userAuditCurrentUser), unparsable: make(map[string]bool)}
}

func (s *fakeAuditStore) record(call string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, call)
}

func (s *fakeAuditStore) setUser(u *share.CLUSUser, rev uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.users[u.Fullname] = userAuditCurrentUser{state: newUserAuditState(u), rev: rev}
}

func (s *fakeAuditStore) load() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, "load")
	if s.loadErr != nil {
		return nil, s.loadErr
	}
	return s.snapshot, nil
}

func (s *fakeAuditStore) current() (map[string]userAuditCurrentUser, map[string]bool, error) {
	s.mu.Lock()
	if s.currentErr != nil {
		err := s.currentErr
		s.mu.Unlock()
		return nil, nil, err
	}
	users := make(map[string]userAuditCurrentUser, len(s.users))
	for n, u := range s.users {
		users[n] = u
	}
	unparsable := make(map[string]bool, len(s.unparsable))
	for n := range s.unparsable {
		unparsable[n] = true
	}
	hook := s.onCurrent
	s.mu.Unlock()

	if hook != nil {
		hook()
	}
	return users, unparsable, nil
}

func (s *fakeAuditStore) userRev(name string) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, "userRev:"+name)
	if u, ok := s.users[name]; ok {
		return u.rev, nil
	}
	return 0, cluster.ErrKeyNotFound
}

func (s *fakeAuditStore) save(data, prev []byte) error {
	if hook := s.onSave; hook != nil {
		hook(s)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, "save")
	if s.saveErr != nil {
		return s.saveErr
	}
	if (s.snapshot == nil) != (prev == nil) || !bytes.Equal(s.snapshot, prev) {
		return errUserAuditConflict
	}
	s.snapshot = data
	s.saves++
	return nil
}

func (s *fakeAuditStore) numSaves() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saves
}

func (s *fakeAuditStore) storedUsers(t *testing.T) map[string]userAuditState {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.snapshot == nil {
		return nil
	}
	m, err := decodeUserAuditSnapshot(s.snapshot)
	if err != nil {
		t.Fatalf("stored record cannot be read: %v", err)
	}
	return m
}

func snapshotOf(t *testing.T, users ...*share.CLUSUser) []byte {
	t.Helper()
	m := make(map[string]userAuditState)
	for _, u := range users {
		m[u.Fullname] = newUserAuditState(u)
	}
	b, err := encodeUserAuditSnapshot(m, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// newRawTracker returns a tracker on the store that has not been started. Recording is manual
// (no timer): tests call persistFor.
func newRawTracker(store *fakeAuditStore) (*userAuditTracker, *eventCapture) {
	c := &eventCapture{}
	tr := newUserAuditTracker(store, c.emit, func() error { store.record("flush"); return nil })
	tr.saveDelay = -1
	tr.retryDelay = 5 * time.Millisecond
	return tr, c
}

func startLeader(t *testing.T, tr *userAuditTracker) uint64 {
	t.Helper()
	term := tr.beginTerm()
	if err := tr.reconcile(term); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	return term
}

// newTestTracker returns the tracker of a leader that has just started with these users in the
// store and no earlier record (so they are its baseline and nothing is reported).
func newTestTracker(users ...*share.CLUSUser) (*userAuditTracker, *eventCapture) {
	tr, c, _ := newTestTrackerStore(users...)
	return tr, c
}

func newTestTrackerStore(users ...*share.CLUSUser) (*userAuditTracker, *eventCapture, *fakeAuditStore) {
	store := newFakeAuditStore()
	for _, u := range users {
		store.setUser(u, nextRev())
	}
	tr, c := newRawTracker(store)
	term := tr.beginTerm()
	if err := tr.reconcile(term); err != nil {
		panic(err)
	}
	return tr, c, store
}

func put(t *testing.T, tr *userAuditTracker, nType cluster.ClusterNotifyType, u *share.CLUSUser) {
	t.Helper()
	b, err := json.Marshal(u)
	if err != nil {
		t.Fatal(err)
	}
	tr.update(nType, userKey(u.Fullname), b, nextRev())
}

func expectEvents(t *testing.T, c *eventCapture, want ...share.TLogEvent) []capturedEvent {
	t.Helper()
	got := c.take()
	if len(got) != len(want) {
		t.Fatalf("got %d events %+v, want %d %v", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i].ev != want[i] {
			t.Fatalf("event %d: got %v (%q), want %v", i, got[i].ev, got[i].msg, want[i])
		}
	}
	return got
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func isActive(tr *userAuditTracker) bool {
	tr.mutex.Lock()
	defer tr.mutex.Unlock()
	return tr.active
}

func isDirty(tr *userAuditTracker) bool {
	tr.mutex.Lock()
	defer tr.mutex.Unlock()
	return tr.dirty
}

func countCalls(s *fakeAuditStore, call string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.calls {
		if c == call {
			n++
		}
	}
	return n
}

// --- what is reported for a change seen as it happens

// The store watcher replays every existing key after start; with the users already compared with
// the record that must not look like a change.
func TestUserAuditReplayAfterStartIsSilent(t *testing.T) {
	admin := testUser("admin", "admin", testSaltedHash)
	bob := testUser("bob", "reader", testSaltedHash2)
	tr, c, store := newTestTrackerStore(admin, bob)

	// the replayed records carry the revisions they already have
	for _, u := range []*share.CLUSUser{admin, bob} {
		b, _ := json.Marshal(u)
		tr.update(cluster.ClusterNotifyAdd, userKey(u.Fullname), b, store.users[u.Fullname].rev)
	}
	// and a replay without a revision is compared by content
	put(t, tr, cluster.ClusterNotifyModify, admin)
	expectEvents(t, c)
}

// Every login rewrites the record; none of that is a security-relevant change.
func TestUserAuditLoginChurnIsSilent(t *testing.T) {
	u := testUser("admin", "admin", testSaltedHash)
	tr, c, store := newTestTrackerStore(u)
	if err := tr.persistFor(tr.term, false); err != nil { // the baseline is recorded
		t.Fatal(err)
	}
	saves := store.numSaves()

	u2 := *u
	u2.LastLoginAt = u.LastLoginAt.Add(time.Hour)
	u2.LoginCount = 41
	u2.FailedLoginCount = 3
	u2.BlockLoginSince = u.LastLoginAt
	u2.AcceptedAlerts = []string{"abc"}
	u2.Locale = "zh_cn"
	u2.Timeout = 3600
	u2.EMail = "someone@example.com"
	put(t, tr, cluster.ClusterNotifyModify, &u2)
	expectEvents(t, c)
	if isDirty(tr) {
		t.Error("a login must not make the record of reported users out of date")
	}
	if store.numSaves() != saves {
		t.Error("a login must not cause the record to be written")
	}
}

func TestUserAuditCreated(t *testing.T) {
	tr, c := newTestTracker(testUser("admin", "admin", testSaltedHash))

	n := testUser("mallory", "admin", testUnsaltedHash)
	put(t, tr, cluster.ClusterNotifyAdd, n)
	got := expectEvents(t, c, share.CLUSEvAuthUserCreated)
	if !strings.Contains(got[0].msg, `"mallory"`) || !strings.Contains(got[0].msg, "role: admin") || !strings.Contains(got[0].msg, "local") {
		t.Errorf("unexpected message %q", got[0].msg)
	}
	if strings.Contains(got[0].msg, "found when") {
		t.Errorf("a change seen as it happened must not say it was found later: %q", got[0].msg)
	}

	// the same record again is not a second creation
	put(t, tr, cluster.ClusterNotifyModify, n)
	expectEvents(t, c)
}

// A modify for a user that is not known (the add was missed) is still reported once.
func TestUserAuditModifyOfUnknownUserIsCreated(t *testing.T) {
	tr, c := newTestTracker()
	put(t, tr, cluster.ClusterNotifyModify, testUser("late", "reader", testSaltedHash))
	expectEvents(t, c, share.CLUSEvAuthUserCreated)
}

func TestUserAuditSSOUserSource(t *testing.T) {
	tr, c := newTestTracker()
	u := testUser("alice@corp", "reader", "")
	u.Server = "okta"
	put(t, tr, cluster.ClusterNotifyAdd, u)
	got := expectEvents(t, c, share.CLUSEvAuthUserCreated)
	if !strings.Contains(got[0].msg, "server okta") {
		t.Errorf("unexpected message %q", got[0].msg)
	}
}

func TestUserAuditRoleChanged(t *testing.T) {
	u := testUser("bob", "reader", testSaltedHash)
	tr, c := newTestTracker(u)

	u2 := *u
	u2.Role = "admin"
	put(t, tr, cluster.ClusterNotifyModify, &u2)
	got := expectEvents(t, c, share.CLUSEvAuthUserRoleChanged)
	if !strings.Contains(got[0].msg, "role reader -> admin") {
		t.Errorf("unexpected message %q", got[0].msg)
	}

	// back to none: empty role is reported as "none", not as an empty string
	u3 := u2
	u3.Role = ""
	put(t, tr, cluster.ClusterNotifyModify, &u3)
	got = expectEvents(t, c, share.CLUSEvAuthUserRoleChanged)
	if !strings.Contains(got[0].msg, "admin -> none") {
		t.Errorf("unexpected message %q", got[0].msg)
	}
}

func TestUserAuditNamespaceRoles(t *testing.T) {
	u := testUser("bob", "", testSaltedHash)
	u.RoleDomains = map[string][]string{"reader": {"ns1", "ns2"}, "admin": {"prod"}}
	tr, c := newTestTracker(u)

	// same assignments in a different order: not a change
	same := *u
	same.RoleDomains = map[string][]string{"admin": {"prod"}, "reader": {"ns2", "ns1"}}
	put(t, tr, cluster.ClusterNotifyModify, &same)
	expectEvents(t, c)

	// an added namespace is
	more := *u
	more.RoleDomains = map[string][]string{"reader": {"ns1", "ns2"}, "admin": {"prod", "kube-system"}}
	put(t, tr, cluster.ClusterNotifyModify, &more)
	got := expectEvents(t, c, share.CLUSEvAuthUserRoleChanged)
	if !strings.Contains(got[0].msg, "namespace roles changed") {
		t.Errorf("unexpected message %q", got[0].msg)
	}
}

func TestUserAuditExtraPermits(t *testing.T) {
	u := testUser("rancher-user", "", "")
	u.Server = "rancher"
	u.ExtraPermitsDomains = []share.CLUSPermitsAssigned{
		{Permits: share.NvPermissions{ReadValue: 1}, Domains: []string{"a", "b"}},
		{Permits: share.NvPermissions{ReadValue: 2}, Domains: []string{"c"}},
	}
	tr, c := newTestTracker(u)

	// reordered entries and domains: not a change
	same := *u
	same.ExtraPermitsDomains = []share.CLUSPermitsAssigned{
		{Permits: share.NvPermissions{ReadValue: 2}, Domains: []string{"c"}},
		{Permits: share.NvPermissions{ReadValue: 1}, Domains: []string{"b", "a"}},
	}
	put(t, tr, cluster.ClusterNotifyModify, &same)
	expectEvents(t, c)

	// a stronger permission is
	more := *u
	more.ExtraPermits = share.NvPermissions{ReadValue: 1, WriteValue: 1}
	put(t, tr, cluster.ClusterNotifyModify, &more)
	got := expectEvents(t, c, share.CLUSEvAuthUserRoleChanged)
	if !strings.Contains(got[0].msg, "extra permissions changed") {
		t.Errorf("unexpected message %q", got[0].msg)
	}
}

// The documented admin password reset writes the unsalted default hash straight into the store.
func TestUserAuditPasswordOverwrittenOutOfBand(t *testing.T) {
	admin := testUser("admin", "admin", testSaltedHash)
	tr, c := newTestTracker(admin)

	reset := *admin
	reset.PasswordHash = testUnsaltedHash // pwd_reset_time left as it was, as in the procedure
	put(t, tr, cluster.ClusterNotifyModify, &reset)
	got := expectEvents(t, c, share.CLUSEvAuthUserPwdChanged)
	if !strings.Contains(got[0].msg, "unsalted") {
		t.Errorf("unexpected message %q", got[0].msg)
	}
	for _, h := range []string{testUnsaltedHash, testSaltedHash} {
		if strings.Contains(got[0].msg, h) || strings.Contains(got[0].msg, h[:16]) {
			t.Errorf("message leaks hash material: %q", got[0].msg)
		}
	}
}

// The first successful login of a user with a legacy unsalted hash re-hashes it. That is expected
// and the message says so, but it is still reported.
func TestUserAuditRehashAtLogin(t *testing.T) {
	u := testUser("legacy", "admin", testUnsaltedHash)
	tr, c := newTestTracker(u)

	re := *u
	re.PasswordHash = testSaltedHash
	re.LoginCount = 1
	put(t, tr, cluster.ClusterNotifyModify, &re)
	got := expectEvents(t, c, share.CLUSEvAuthUserPwdChanged)
	if !strings.Contains(got[0].msg, "re-hashed") {
		t.Errorf("unexpected message %q", got[0].msg)
	}

	// an unsalted-to-salted change that also moves pwd_reset_time is a real password change
	u2 := testUser("legacy2", "admin", testUnsaltedHash)
	tr2, c2 := newTestTracker(u2)
	ch := *u2
	ch.PasswordHash = testSaltedHash
	ch.PwdResetTime = u2.PwdResetTime.Add(time.Minute)
	put(t, tr2, cluster.ClusterNotifyModify, &ch)
	got = expectEvents(t, c2, share.CLUSEvAuthUserPwdChanged)
	if strings.Contains(got[0].msg, "re-hashed") {
		t.Errorf("a real password change must not be described as a re-hash: %q", got[0].msg)
	}
}

func TestUserAuditPasswordAndRoleTogether(t *testing.T) {
	u := testUser("bob", "reader", testSaltedHash)
	tr, c := newTestTracker(u)

	both := *u
	both.Role = "admin"
	both.PasswordHash = testSaltedHash2
	put(t, tr, cluster.ClusterNotifyModify, &both)
	expectEvents(t, c, share.CLUSEvAuthUserRoleChanged, share.CLUSEvAuthUserPwdChanged)
}

func TestUserAuditDelete(t *testing.T) {
	u := testUser("bob", "reader", testSaltedHash)
	tr, c := newTestTracker(u)

	tr.update(cluster.ClusterNotifyDelete, userKey("bob"), nil, 0)
	got := expectEvents(t, c, share.CLUSEvAuthUserDeleted)
	if !strings.Contains(got[0].msg, `"bob"`) || !strings.Contains(got[0].msg, "role: reader") {
		t.Errorf("unexpected message %q", got[0].msg)
	}

	// deleting something that is not known is silent
	tr.update(cluster.ClusterNotifyDelete, userKey("bob"), nil, 0)
	tr.update(cluster.ClusterNotifyDelete, userKey("nobody"), nil, 0)
	expectEvents(t, c)

	// and a re-created user is reported again
	put(t, tr, cluster.ClusterNotifyAdd, u)
	expectEvents(t, c, share.CLUSEvAuthUserCreated)
}

// A record that cannot be parsed raises nothing and does not disturb the last good state.
func TestUserAuditUnparseableRecord(t *testing.T) {
	u := testUser("bob", "reader", testSaltedHash)
	tr, c := newTestTracker(u)

	tr.update(cluster.ClusterNotifyModify, userKey("bob"), []byte("{not json"), nextRev())
	expectEvents(t, c)

	put(t, tr, cluster.ClusterNotifyModify, u) // identical to the last good record
	expectEvents(t, c)

	up := *u
	up.Role = "admin"
	put(t, tr, cluster.ClusterNotifyModify, &up) // changed against the last good record
	expectEvents(t, c, share.CLUSEvAuthUserRoleChanged)
}

func TestUserAuditKeyDecoding(t *testing.T) {
	tr, c := newTestTracker()
	put(t, tr, cluster.ClusterNotifyAdd, testUser("ops team/ü@corp.example", "reader", testSaltedHash))
	got := expectEvents(t, c, share.CLUSEvAuthUserCreated)
	if !strings.Contains(got[0].msg, `"ops team/ü@corp.example"`) {
		t.Errorf("user name not decoded in %q", got[0].msg)
	}

	// an empty name (bare store key) is ignored
	tr.update(cluster.ClusterNotifyAdd, share.CLUSConfigUserStore, []byte("{}"), nextRev())
	expectEvents(t, c)
}

// An update that is delivered late, after a newer one has been seen, is ignored; so is one for a
// user that has since been deleted, which would otherwise bring it back.
func TestUserAuditStaleCallbacksAreIgnored(t *testing.T) {
	u := testUser("bob", "reader", testSaltedHash)
	tr, c, store := newTestTrackerStore(u)
	rev := store.users["bob"].rev

	older := *u
	older.Role = "admin"
	b, _ := json.Marshal(&older)
	tr.update(cluster.ClusterNotifyModify, userKey("bob"), b, rev-1)
	tr.update(cluster.ClusterNotifyModify, userKey("bob"), b, rev) // same revision as already seen
	expectEvents(t, c)

	tr.update(cluster.ClusterNotifyModify, userKey("bob"), b, rev+10) // newer: a real change
	expectEvents(t, c, share.CLUSEvAuthUserRoleChanged)

	tr.update(cluster.ClusterNotifyDelete, userKey("bob"), nil, 0)
	expectEvents(t, c, share.CLUSEvAuthUserDeleted)
	tr.update(cluster.ClusterNotifyModify, userKey("bob"), b, rev+5) // older than the last seen
	expectEvents(t, c)
	tr.update(cluster.ClusterNotifyModify, userKey("bob"), b, rev+20) // a genuine re-creation
	expectEvents(t, c, share.CLUSEvAuthUserCreated)
}

func TestUserAuditConcurrent(t *testing.T) {
	tr, c := newTestTracker(testUser("admin", "admin", testSaltedHash))
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				put(t, tr, cluster.ClusterNotifyModify, testUser("admin", "admin", testSaltedHash))
			}
		}()
	}
	wg.Wait()
	expectEvents(t, c)
}

// The new events must be wired into the event table, otherwise they would be dropped or logged
// without a name, category and level.
func TestUserAuditEventsHaveLogMetadata(t *testing.T) {
	for _, ev := range []share.TLogEvent{
		share.CLUSEvAuthUserCreated, share.CLUSEvAuthUserDeleted,
		share.CLUSEvAuthUserRoleChanged, share.CLUSEvAuthUserPwdChanged,
	} {
		info, ok := common.LogEventMap[ev]
		if !ok || info.Name == "" || info.Category == "" || info.Level == "" {
			t.Errorf("event %d has no complete entry in LogEventMap: %+v", ev, info)
		}
	}
}

// --- followers, and changes made while nobody was reporting

// A follower reports nothing and keeps nothing: a change it sees while it is not the leader is
// reported by the leader's comparison with the record, not lost.
func TestUserAuditFollowerIgnoresChanges(t *testing.T) {
	store := newFakeAuditStore()
	tr, c := newRawTracker(store)

	put(t, tr, cluster.ClusterNotifyAdd, testUser("mallory", "admin", testUnsaltedHash))
	expectEvents(t, c)
	if len(tr.pending) != 0 || len(tr.reported) != 0 {
		t.Errorf("a follower must not hold state: pending=%d reported=%d", len(tr.pending), len(tr.reported))
	}
}

// The failure this design exists for: the leader died, and changes were made before the next
// leader took over. Every surviving controller saw the changes as a follower. The new leader
// reports them from the record.
func TestUserAuditChangesDuringLeaderGapAreReported(t *testing.T) {
	admin := testUser("admin", "admin", testSaltedHash)
	bob := testUser("bob", "reader", testSaltedHash2)
	carol := testUser("carol", "reader", testSaltedHash)

	store := newFakeAuditStore()
	store.snapshot = snapshotOf(t, admin, bob, carol) // what the old leader had reported

	// during the gap: the admin password is overwritten, a user is added, one is promoted, one is removed
	reset := *admin
	reset.PasswordHash = testUnsaltedHash
	mallory := testUser("mallory", "admin", testUnsaltedHash)
	bobAdmin := *bob
	bobAdmin.Role = "admin"
	store.setUser(&reset, nextRev())
	store.setUser(mallory, nextRev())
	store.setUser(&bobAdmin, nextRev())
	// carol is gone

	tr, c := newRawTracker(store)
	// the follower-side callbacks for those changes arrive and are ignored
	put(t, tr, cluster.ClusterNotifyModify, &reset)
	put(t, tr, cluster.ClusterNotifyAdd, mallory)
	expectEvents(t, c)

	startLeader(t, tr)

	got := c.take()
	want := []struct {
		ev   share.TLogEvent
		part string
	}{
		{share.CLUSEvAuthUserPwdChanged, `"admin"`}, // sorted by user name
		{share.CLUSEvAuthUserRoleChanged, `"bob"`},
		{share.CLUSEvAuthUserDeleted, `"carol"`},
		{share.CLUSEvAuthUserCreated, `"mallory"`},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d events %+v, want %d", len(got), got, len(want))
	}
	for i, w := range want {
		if got[i].ev != w.ev || !strings.Contains(got[i].msg, w.part) {
			t.Errorf("event %d: got %v %q, want %v about %s", i, got[i].ev, got[i].msg, w.ev, w.part)
		}
		if !strings.Contains(got[i].msg, "found when this controller became the leader") {
			t.Errorf("event %d does not say it was found later: %q", i, got[i].msg)
		}
	}

	// once recorded, the same changes are not found again by the next leader
	if err := tr.persistFor(tr.term, false); err != nil {
		t.Fatal(err)
	}
	tr2, c2 := newRawTracker(store)
	startLeader(t, tr2)
	expectEvents(t, c2)
}

// Nothing changed since the last report: a new leader is silent and has nothing to record.
func TestUserAuditNewLeaderWithNothingNewIsSilent(t *testing.T) {
	admin := testUser("admin", "admin", testSaltedHash)
	store := newFakeAuditStore()
	store.snapshot = snapshotOf(t, admin)
	store.setUser(admin, nextRev())

	tr, c := newRawTracker(store)
	startLeader(t, tr)
	expectEvents(t, c)
	if isDirty(tr) || !isActive(tr) {
		t.Errorf("dirty=%v active=%v, want clean and active", isDirty(tr), isActive(tr))
	}
	if store.numSaves() != 0 {
		t.Error("nothing was reported, so the record must not be rewritten")
	}
}

// The first leader with no record (a new install, or an upgrade) takes the current users as the
// baseline without reporting them, and records it.
func TestUserAuditFirstRunBaselineIsSilentAndRecorded(t *testing.T) {
	store := newFakeAuditStore()
	store.setUser(testUser("admin", "admin", testSaltedHash), nextRev())
	store.setUser(testUser("bob", "reader", testSaltedHash2), nextRev())

	tr, c := newRawTracker(store)
	term := startLeader(t, tr)
	expectEvents(t, c)
	if !isDirty(tr) {
		t.Fatal("the baseline must be recorded")
	}
	if err := tr.persistFor(term, false); err != nil {
		t.Fatal(err)
	}
	if got := store.storedUsers(t); len(got) != 2 {
		t.Errorf("recorded %d users, want 2", len(got))
	}
}

// A record that cannot be read does not stop the audit and does not hide later changes: it is
// replaced by the current users.
func TestUserAuditUnreadableRecordStartsFresh(t *testing.T) {
	for name, raw := range map[string][]byte{
		"not gzip":  []byte("garbage"),
		"not json":  utils.GzipBytes([]byte("{nope")),
		"version 0": utils.GzipBytes([]byte(`{"v":0,"users":{}}`)),
		"version 9": utils.GzipBytes([]byte(`{"v":9,"users":{}}`)),
	} {
		t.Run(name, func(t *testing.T) {
			store := newFakeAuditStore()
			store.snapshot = raw
			store.setUser(testUser("admin", "admin", testSaltedHash), nextRev())

			tr, c := newRawTracker(store)
			term := startLeader(t, tr)
			expectEvents(t, c)
			if err := tr.persistFor(term, false); err != nil {
				t.Fatal(err)
			}
			if got := store.storedUsers(t); len(got) != 1 {
				t.Errorf("record not replaced: %d users", len(got))
			}
			put(t, tr, cluster.ClusterNotifyAdd, testUser("mallory", "admin", testUnsaltedHash))
			expectEvents(t, c, share.CLUSEvAuthUserCreated)
		})
	}
}

// An error while reading the users must never look like "every user was deleted".
func TestUserAuditReadErrorIsNotAnEmptyStore(t *testing.T) {
	admin := testUser("admin", "admin", testSaltedHash)
	store := newFakeAuditStore()
	store.snapshot = snapshotOf(t, admin)
	store.setUser(admin, nextRev())

	tr, c := newRawTracker(store)
	term := tr.beginTerm()

	store.currentErr = errors.New("store unavailable")
	if err := tr.reconcile(term); err == nil {
		t.Fatal("expected the read error")
	}
	store.currentErr = nil
	store.loadErr = errors.New("store unavailable")
	if err := tr.reconcile(term); err == nil {
		t.Fatal("expected the read error")
	}
	expectEvents(t, c)
	if isActive(tr) {
		t.Fatal("must not start reporting from a failed comparison")
	}

	store.loadErr = nil
	if err := tr.reconcile(term); err != nil {
		t.Fatal(err)
	}
	expectEvents(t, c)
	if !isActive(tr) {
		t.Fatal("must be active once the comparison succeeded")
	}
}

// A record that cannot be parsed is not a deleted user, and keeps its last reported state.
func TestUserAuditUnparsableUserInStoreIsNotDeleted(t *testing.T) {
	admin := testUser("admin", "admin", testSaltedHash)
	bob := testUser("bob", "reader", testSaltedHash2)
	store := newFakeAuditStore()
	store.snapshot = snapshotOf(t, admin, bob)
	store.setUser(admin, nextRev())
	store.unparsable["bob"] = true

	tr, c := newRawTracker(store)
	startLeader(t, tr)
	expectEvents(t, c)

	// when it is readable again it is compared with the last good state
	bobAdmin := *bob
	bobAdmin.Role = "admin"
	put(t, tr, cluster.ClusterNotifyModify, &bobAdmin)
	expectEvents(t, c, share.CLUSEvAuthUserRoleChanged)
}

// Changes that are delivered to the watcher while the comparison is under way are not lost, and
// are not mistaken for old ones.
func TestUserAuditChangesDuringReconcileAreApplied(t *testing.T) {
	admin := testUser("admin", "admin", testSaltedHash)
	store := newFakeAuditStore()
	store.snapshot = snapshotOf(t, admin)
	adminRev := nextRev()
	store.setUser(admin, adminRev)

	tr, c := newRawTracker(store)
	mallory := testUser("mallory", "admin", testUnsaltedHash)
	stale := *admin
	stale.Role = "reader"
	store.onCurrent = func() {
		// made after the users were read, so not in the comparison
		store.setUser(mallory, nextRev())
		put(t, tr, cluster.ClusterNotifyAdd, mallory)
		// delivered late: older than what was read
		b, _ := json.Marshal(&stale)
		tr.update(cluster.ClusterNotifyModify, userKey("admin"), b, adminRev-1)
	}
	startLeader(t, tr)

	got := expectEvents(t, c, share.CLUSEvAuthUserCreated)
	if strings.Contains(got[0].msg, "found when") {
		t.Errorf("seen as it happened, so must not be described as found later: %q", got[0].msg)
	}
}

// A pending modification for a user that was deleted before current() reads it must not emit
// a false User.Created event or restore the user to the audit record.
func TestUserAuditPendingModificationForDeletedUserIgnored(t *testing.T) {
	admin := testUser("admin", "admin", testSaltedHash)
	bob := testUser("bob", "reader", testSaltedHash2)
	store := newFakeAuditStore()
	store.snapshot = snapshotOf(t, admin, bob)
	store.setUser(admin, nextRev())
	// bob was in the snapshot, but is deleted from the store before current() runs

	tr, c := newRawTracker(store)
	bobModified := *bob
	bobModified.Role = "admin"
	store.onCurrent = func() {
		// A late modification arrives while reconcile is in progress
		put(t, tr, cluster.ClusterNotifyModify, &bobModified)
	}
	startLeader(t, tr)

	// Reconcile diff should report bob deleted
	expectEvents(t, c, share.CLUSEvAuthUserDeleted)

	// Bob must NOT be restored to reported users, and no UserCreated event emitted
	if _, ok := tr.reported["bob"]; ok {
		t.Fatal("bob should not be present in reported state after deletion")
	}
}

// Followers drop what they see; becoming the leader and losing it again is clean in both directions.
func TestUserAuditLeadershipTerms(t *testing.T) {
	admin := testUser("admin", "admin", testSaltedHash)
	store := newFakeAuditStore()
	store.setUser(admin, nextRev())
	tr, c := newRawTracker(store)

	term1 := tr.beginTerm()
	term2 := tr.beginTerm() // leadership regained before the first comparison finished
	if err := tr.reconcile(term1); !errors.Is(err, errUserAuditStaleTerm) {
		t.Fatalf("the first term must be stale, got %v", err)
	}
	if err := tr.reconcile(term2); err != nil {
		t.Fatal(err)
	}

	tr.loseLeader()
	if isActive(tr) {
		t.Fatal("must stop reporting when leadership is lost")
	}
	put(t, tr, cluster.ClusterNotifyAdd, testUser("mallory", "admin", testUnsaltedHash))
	expectEvents(t, c)

	// a comparison that was under way when leadership was lost must not turn reporting back on
	term3 := tr.beginTerm()
	tr.loseLeader()
	if err := tr.reconcile(term3); !errors.Is(err, errUserAuditStaleTerm) {
		t.Fatalf("got %v, want a stale term", err)
	}
	if isActive(tr) {
		t.Fatal("a stale comparison must not make a follower report")
	}
}

// --- recording what has been reported

// The record must not get ahead of the events it covers: the events are made durable first.
func TestUserAuditRecordFollowsEventFlush(t *testing.T) {
	tr, _, store := newTestTrackerStore(testUser("admin", "admin", testSaltedHash))
	put(t, tr, cluster.ClusterNotifyAdd, testUser("mallory", "admin", testUnsaltedHash))

	if err := tr.persistFor(tr.term, false); err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	calls := append([]string(nil), store.calls...)
	store.mu.Unlock()
	last := len(calls) - 1
	if last < 1 || calls[last] != "save" || calls[last-1] != "flush" {
		t.Errorf("want flush then save at the end, got %v", calls)
	}
	if isDirty(tr) {
		t.Error("must be clean after a successful save")
	}
}

// The record holds user names, roles and truncated digests, never a password hash.
func TestUserAuditRecordHoldsNoPasswordHash(t *testing.T) {
	tr, _, store := newTestTrackerStore(
		testUser("admin", "admin", testUnsaltedHash), testUser("bob", "reader", testSaltedHash))
	if err := tr.persistFor(tr.term, false); err != nil {
		t.Fatal(err)
	}

	store.mu.Lock()
	raw := store.snapshot
	store.mu.Unlock()
	plain := string(utils.GunzipBytes(raw))
	if plain == "" {
		t.Fatal("record is not gzip JSON")
	}
	for _, h := range []string{testUnsaltedHash, testSaltedHash, testUnsaltedHash[:20], testSaltedHash[:20]} {
		if strings.Contains(plain, h) {
			t.Errorf("the record contains password hash material %q", h[:12])
		}
	}
	if !strings.Contains(plain, `"admin"`) || !strings.Contains(plain, `"bob"`) {
		t.Errorf("record does not list the users: %s", plain)
	}
}

func TestUserAuditRecordRoundTrip(t *testing.T) {
	u := testUser("rancher-user", "reader", testSaltedHash)
	u.Server = "rancher"
	u.RoleDomains = map[string][]string{"admin": {"b", "a"}}
	u.ExtraPermitsDomains = []share.CLUSPermitsAssigned{{Permits: share.NvPermissions{ReadValue: 1}, Domains: []string{"x"}}}
	want := map[string]userAuditState{"rancher-user": newUserAuditState(u)}

	raw, err := encodeUserAuditSnapshot(want, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeUserAuditSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}
	g, w := got["rancher-user"], want["rancher-user"]
	if g.Role != w.Role || g.RoleDomains != w.RoleDomains || g.ExtraPermits != w.ExtraPermits ||
		g.PwdDigest != w.PwdDigest || g.PwdSalted != w.PwdSalted || !g.PwdResetTime.Equal(w.PwdResetTime) || g.Server != w.Server {
		t.Errorf("round trip changed the state:\n got %+v\nwant %+v", g, w)
	}
}

// What the old leader reported but could not record is reported again by the next one: a
// duplicate is possible, a lost event is not.
func TestUserAuditUnrecordedChangeIsReportedAgainByNextLeader(t *testing.T) {
	admin := testUser("admin", "admin", testSaltedHash)
	tr1, c1, store := newTestTrackerStore(admin)
	if err := tr1.persistFor(tr1.term, false); err != nil { // the baseline is recorded
		t.Fatal(err)
	}

	mallory := testUser("mallory", "admin", testUnsaltedHash)
	store.setUser(mallory, nextRev())
	put(t, tr1, cluster.ClusterNotifyAdd, mallory)
	expectEvents(t, c1, share.CLUSEvAuthUserCreated)
	// the first leader dies here, before recording it

	tr2, c2 := newRawTracker(store)
	startLeader(t, tr2)
	got := expectEvents(t, c2, share.CLUSEvAuthUserCreated)
	if !strings.Contains(got[0].msg, `"mallory"`) {
		t.Errorf("unexpected message %q", got[0].msg)
	}
}

// Changes are batched: several within the delay are recorded once, after the events are flushed.
func TestUserAuditChangesAreRecordedInOneBatch(t *testing.T) {
	store := newFakeAuditStore()
	store.setUser(testUser("admin", "admin", testSaltedHash), nextRev())
	tr, c := newRawTracker(store)
	tr.saveDelay = 150 * time.Millisecond
	startLeader(t, tr) // baseline: recorded after the delay
	waitFor(t, "baseline to be recorded", func() bool { return store.numSaves() == 1 })

	for _, n := range []string{"u1", "u2", "u3", "u4"} {
		put(t, tr, cluster.ClusterNotifyAdd, testUser(n, "reader", testSaltedHash))
	}
	if c.count() != 4 {
		t.Fatalf("got %d events, want 4", c.count())
	}
	if store.numSaves() != 1 {
		t.Fatal("must not record before the delay has passed")
	}
	waitFor(t, "the batch to be recorded", func() bool { return store.numSaves() == 2 })
	time.Sleep(300 * time.Millisecond)
	if n := store.numSaves(); n != 2 {
		t.Errorf("%d recordings, want 2 (baseline + one batch)", n)
	}
	if got := store.storedUsers(t); len(got) != 5 {
		t.Errorf("recorded %d users, want 5", len(got))
	}
	waitFor(t, "clean", func() bool { return !isDirty(tr) })
}

// A store that cannot be written does not stop the reporting, and the recording is retried.
func TestUserAuditRecordingIsRetried(t *testing.T) {
	store := newFakeAuditStore()
	store.setUser(testUser("admin", "admin", testSaltedHash), nextRev())
	tr, c := newRawTracker(store)
	tr.saveDelay = 5 * time.Millisecond
	store.saveErr = errors.New("store unavailable")
	startLeader(t, tr)

	put(t, tr, cluster.ClusterNotifyAdd, testUser("mallory", "admin", testUnsaltedHash))
	expectEvents(t, c, share.CLUSEvAuthUserCreated)
	waitFor(t, "a first failed attempt", func() bool { return countCalls(store, "save") >= 1 })

	store.mu.Lock()
	store.saveErr = nil
	store.mu.Unlock()
	waitFor(t, "the retry to succeed", func() bool { return store.numSaves() >= 1 && !isDirty(tr) })
	if got := store.storedUsers(t); len(got) != 2 {
		t.Errorf("recorded %d users, want 2", len(got))
	}
}

// Another writer changed the record (two controllers believed they were the leader): compare
// again with what they wrote. Reporting twice is acceptable; reporting never is not.
func TestUserAuditConflictingWriterTriggersNewComparison(t *testing.T) {
	admin := testUser("admin", "admin", testSaltedHash)
	tr, c, store := newTestTrackerStore(admin)
	if err := tr.persistFor(tr.term, false); err != nil {
		t.Fatal(err)
	}

	mallory := testUser("mallory", "admin", testUnsaltedHash)
	store.setUser(mallory, nextRev())
	put(t, tr, cluster.ClusterNotifyAdd, mallory)
	expectEvents(t, c, share.CLUSEvAuthUserCreated)

	other := snapshotOf(t, admin) // the other writer had not reported mallory
	store.onSave = func(s *fakeAuditStore) {
		s.mu.Lock()
		s.snapshot = other
		s.mu.Unlock()
	}
	if err := tr.persistFor(tr.term, false); !errors.Is(err, errUserAuditConflict) {
		t.Fatalf("got %v, want a conflict", err)
	}
	store.mu.Lock()
	store.onSave = nil
	store.mu.Unlock()

	waitFor(t, "the new comparison", func() bool { return isActive(tr) && c.count() == 1 })
	got := expectEvents(t, c, share.CLUSEvAuthUserCreated)
	if !strings.Contains(got[0].msg, "found when") || !strings.Contains(got[0].msg, `"mallory"`) {
		t.Errorf("unexpected message %q", got[0].msg)
	}
}

// What was reported but not recorded is recorded when leadership is lost and when the controller
// stops, so that the next leader does not repeat it.
func TestUserAuditRecordedOnLeadershipLossAndShutdown(t *testing.T) {
	tr, c, store := newTestTrackerStore(testUser("admin", "admin", testSaltedHash))
	if err := tr.persistFor(tr.term, false); err != nil {
		t.Fatal(err)
	}
	before := store.numSaves()

	put(t, tr, cluster.ClusterNotifyAdd, testUser("u1", "reader", testSaltedHash))
	expectEvents(t, c, share.CLUSEvAuthUserCreated)
	tr.loseLeader()
	waitFor(t, "the record to be written on leadership loss", func() bool { return store.numSaves() == before+1 })
	if got := store.storedUsers(t); len(got) != 2 {
		t.Errorf("recorded %d users, want 2", len(got))
	}

	tr2, c2, store2 := newTestTrackerStore(testUser("admin", "admin", testSaltedHash))
	if err := tr2.persistFor(tr2.term, false); err != nil {
		t.Fatal(err)
	}
	put(t, tr2, cluster.ClusterNotifyAdd, testUser("u2", "reader", testSaltedHash))
	expectEvents(t, c2, share.CLUSEvAuthUserCreated)
	tr2.shutdown()
	if got := store2.storedUsers(t); len(got) != 2 {
		t.Errorf("recorded %d users after shutdown, want 2", len(got))
	}
}

// A record too big for the store is not retried for ever; the reporting carries on without it.
func TestUserAuditRecordTooLargeStillReports(t *testing.T) {
	old := cluster.KVValueSizeMax
	cluster.KVValueSizeMax = 100
	defer func() { cluster.KVValueSizeMax = old }()

	tr, c, store := newTestTrackerStore(testUser("admin", "admin", testSaltedHash))
	if err := tr.persistFor(tr.term, false); err != nil {
		t.Fatal(err)
	}
	if store.numSaves() != 0 {
		t.Fatal("a record that does not fit must not be written")
	}
	put(t, tr, cluster.ClusterNotifyAdd, testUser("mallory", "admin", testUnsaltedHash))
	expectEvents(t, c, share.CLUSEvAuthUserCreated)
}

// Leadership changing hands while changes arrive: only for the race detector.
func TestUserAuditLeadershipChurnUnderLoad(t *testing.T) {
	store := newFakeAuditStore()
	store.setUser(testUser("admin", "admin", testSaltedHash), nextRev())
	tr, _ := newRawTracker(store)
	tr.saveDelay = time.Millisecond

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					put(t, tr, cluster.ClusterNotifyModify, testUser("admin", "admin", testSaltedHash))
				}
			}
		}()
	}
	for i := 0; i < 50; i++ {
		tr.becomeLeader()
		time.Sleep(time.Millisecond)
		tr.loseLeader()
	}
	close(stop)
	wg.Wait()
	tr.shutdown()
}

// A change that arrives while the record is being written is not covered by that write: it must
// be recorded by the next one.
func TestUserAuditChangeDuringRecordingIsRecordedToo(t *testing.T) {
	store := newFakeAuditStore()
	store.setUser(testUser("admin", "admin", testSaltedHash), nextRev())
	tr, c := newRawTracker(store)
	tr.saveDelay = 5 * time.Millisecond
	startLeader(t, tr)
	waitFor(t, "baseline to be recorded", func() bool { return store.numSaves() == 1 })

	var once sync.Once
	store.mu.Lock()
	store.onSave = func(*fakeAuditStore) {
		once.Do(func() { put(t, tr, cluster.ClusterNotifyAdd, testUser("second", "reader", testSaltedHash)) })
	}
	store.mu.Unlock()

	put(t, tr, cluster.ClusterNotifyAdd, testUser("first", "reader", testSaltedHash))
	waitFor(t, "both changes to be recorded", func() bool {
		return store.numSaves() >= 3 && !isDirty(tr)
	})
	if got := store.storedUsers(t); len(got) != 3 {
		t.Errorf("recorded %d users, want 3 (admin, first, second)", len(got))
	}
	if c.count() != 2 {
		t.Errorf("got %d events, want 2", c.count())
	}
}

// A controller that has since started a new term must not write what it knew in the old one.
func TestUserAuditStaleTermDoesNotRecord(t *testing.T) {
	tr, _, store := newTestTrackerStore(testUser("admin", "admin", testSaltedHash))
	if err := tr.persistFor(tr.term, false); err != nil {
		t.Fatal(err)
	}
	old := tr.term
	put(t, tr, cluster.ClusterNotifyAdd, testUser("mallory", "admin", testUnsaltedHash))

	tr.beginTerm() // leadership was lost and regained; the old term is over
	saves := store.numSaves()
	if err := tr.persistFor(old, false); err != nil {
		t.Fatal(err)
	}
	if store.numSaves() != saves {
		t.Error("a record from an old term must not be written")
	}
}

// --- the cluster store adapter: its compare-and-swap decides whether another writer is noticed

type fakeKV struct {
	vals    map[string][]byte
	revs    map[string]uint64
	next    uint64
	getErr  map[string]error
	putErr  error
	keysErr error
	puts    []uint64 // the revision each put was made against
}

func newFakeKV() *fakeKV {
	return &fakeKV{vals: map[string][]byte{}, revs: map[string]uint64{}, next: 100, getErr: map[string]error{}}
}

func (k *fakeKV) set(key string, v []byte) {
	k.next++
	k.vals[key], k.revs[key] = v, k.next
}

func (k *fakeKV) store() clusterUserAuditStore {
	return clusterUserAuditStore{
		getRev: func(key string) ([]byte, uint64, error) {
			if err := k.getErr[key]; err != nil {
				return nil, 0, err
			}
			v, ok := k.vals[key]
			if !ok {
				return nil, 0, cluster.ErrKeyNotFound
			}
			return v, k.revs[key], nil
		},
		putRev: func(key string, value []byte, rev uint64) error {
			k.puts = append(k.puts, rev)
			if k.putErr != nil {
				return k.putErr
			}
			if cur, ok := k.revs[key]; (ok && cur != rev) || (!ok && rev != 0) {
				return cluster.ErrPutCAS
			}
			k.set(key, value)
			return nil
		},
		storeKeys: func(store string) ([]string, error) {
			if k.keysErr != nil {
				return nil, k.keysErr
			}
			var keys []string
			for key := range k.vals {
				if strings.HasPrefix(key, store) {
					keys = append(keys, key)
				}
			}
			if keys == nil {
				return nil, cluster.ErrEmptyStore
			}
			return keys, nil
		},
	}
}

func TestUserAuditStoreLoad(t *testing.T) {
	kv := newFakeKV()
	s := kv.store()
	if v, err := s.load(); v != nil || err != nil {
		t.Errorf("no record: got %v, %v; want nil, nil", v, err)
	}
	kv.set(share.CLUSUserAuditKey, []byte("x"))
	if v, err := s.load(); string(v) != "x" || err != nil {
		t.Errorf("got %q, %v", v, err)
	}
	kv.getErr[share.CLUSUserAuditKey] = errors.New("boom")
	if _, err := s.load(); err == nil {
		t.Error("a read error must be returned, not taken for 'no record'")
	}
}

func TestUserAuditStoreSave(t *testing.T) {
	key := share.CLUSUserAuditKey

	t.Run("create when there is none", func(t *testing.T) {
		kv := newFakeKV()
		if err := kv.store().save([]byte("new"), nil); err != nil {
			t.Fatal(err)
		}
		if string(kv.vals[key]) != "new" || len(kv.puts) != 1 || kv.puts[0] != 0 {
			t.Errorf("value %q, puts %v: want a create-only put (revision 0)", kv.vals[key], kv.puts)
		}
	})
	t.Run("replace what we last wrote", func(t *testing.T) {
		kv := newFakeKV()
		kv.set(key, []byte("old"))
		rev := kv.revs[key]
		if err := kv.store().save([]byte("new"), []byte("old")); err != nil {
			t.Fatal(err)
		}
		if string(kv.vals[key]) != "new" || kv.puts[0] != rev {
			t.Errorf("value %q, put against %v, want the revision just read (%d)", kv.vals[key], kv.puts, rev)
		}
	})
	t.Run("someone else changed it", func(t *testing.T) {
		kv := newFakeKV()
		kv.set(key, []byte("theirs"))
		if err := kv.store().save([]byte("new"), []byte("old")); !errors.Is(err, errUserAuditConflict) {
			t.Fatalf("got %v, want a conflict", err)
		}
		if string(kv.vals[key]) != "theirs" || len(kv.puts) != 0 {
			t.Errorf("their record was overwritten or a put was attempted: %q %v", kv.vals[key], kv.puts)
		}
	})
	t.Run("someone else created it", func(t *testing.T) {
		kv := newFakeKV()
		kv.set(key, []byte("theirs"))
		if err := kv.store().save([]byte("new"), nil); !errors.Is(err, errUserAuditConflict) {
			t.Fatalf("got %v, want a conflict", err)
		}
		if string(kv.vals[key]) != "theirs" {
			t.Error("their record was overwritten")
		}
	})
	t.Run("someone else deleted it", func(t *testing.T) {
		kv := newFakeKV()
		if err := kv.store().save([]byte("new"), []byte("old")); !errors.Is(err, errUserAuditConflict) {
			t.Fatalf("got %v, want a conflict", err)
		}
	})
	t.Run("changed between the read and the put", func(t *testing.T) {
		kv := newFakeKV()
		kv.set(key, []byte("old"))
		s := kv.store()
		read := s.getRev
		s.getRev = func(k string) ([]byte, uint64, error) {
			v, rev, err := read(k)
			kv.set(key, []byte("theirs")) // after we have read it
			return v, rev, err
		}
		if err := s.save([]byte("new"), []byte("old")); !errors.Is(err, errUserAuditConflict) {
			t.Fatalf("a CAS failure must be a conflict, got %v", err)
		}
	})
	t.Run("errors are not conflicts", func(t *testing.T) {
		kv := newFakeKV()
		kv.set(key, []byte("old"))
		kv.putErr = errors.New("boom")
		if err := kv.store().save([]byte("new"), []byte("old")); err == nil || errors.Is(err, errUserAuditConflict) {
			t.Fatalf("got %v, want the put error", err)
		}
		kv2 := newFakeKV()
		kv2.getErr[key] = errors.New("boom")
		if err := kv2.store().save([]byte("new"), nil); err == nil || errors.Is(err, errUserAuditConflict) {
			t.Fatalf("got %v, want the read error", err)
		}
	})
}

func TestUserAuditStoreCurrent(t *testing.T) {
	kv := newFakeKV()
	s := kv.store()

	users, unparsable, err := s.current()
	if err != nil || len(users) != 0 || len(unparsable) != 0 {
		t.Fatalf("empty store: got %v %v %v, want no users and no error", users, unparsable, err)
	}

	good, _ := json.Marshal(testUser("admin", "admin", testSaltedHash))
	esc, _ := json.Marshal(testUser("ops team/ü@corp", "reader", testSaltedHash))
	kv.set(userKey("admin"), good)
	kv.set(userKey("ops team/ü@corp"), esc)
	kv.set(userKey("broken"), []byte("{not json"))
	kv.set(userKey("gone"), good)

	// "gone" is listed and then deleted before it is read
	inner := s.getRev
	s.getRev = func(key string) ([]byte, uint64, error) {
		if key == userKey("gone") {
			return nil, 0, cluster.ErrKeyNotFound
		}
		return inner(key)
	}
	users, unparsable, err = s.current()
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 2 || users["admin"].rev != kv.revs[userKey("admin")] || users["ops team/ü@corp"].rev == 0 {
		t.Errorf("users %+v: want admin and the unescaped name, with their revisions", users)
	}
	if !unparsable["broken"] || len(unparsable) != 1 {
		t.Errorf("unparsable %v, want only broken", unparsable)
	}
	if _, ok := users["gone"]; ok {
		t.Error("a user deleted while listing must be left out")
	}

	// errors must come back as errors: an empty result must never mean "could not read"
	kv.keysErr = errors.New("boom")
	if _, _, err := s.current(); err == nil {
		t.Error("a listing error must be returned")
	}
	kv.keysErr = nil
	kv.getErr[userKey("admin")] = errors.New("boom")
	s2 := kv.store()
	if _, _, err := s2.current(); err == nil {
		t.Error("a read error must be returned")
	}
}

// What is recorded is what had been reported when the write started. A change that came in during
// the write is not in it, so the record must still count as out of date.
func TestUserAuditChangeDuringRecordingKeepsRecordDirty(t *testing.T) {
	tr, c, store := newTestTrackerStore(testUser("admin", "admin", testSaltedHash))
	if err := tr.persistFor(tr.term, false); err != nil {
		t.Fatal(err)
	}
	put(t, tr, cluster.ClusterNotifyAdd, testUser("first", "reader", testSaltedHash))
	expectEvents(t, c, share.CLUSEvAuthUserCreated)

	store.onSave = func(*fakeAuditStore) {
		put(t, tr, cluster.ClusterNotifyAdd, testUser("second", "reader", testSaltedHash))
	}
	if err := tr.persistFor(tr.term, false); err != nil {
		t.Fatal(err)
	}
	store.onSave = nil
	expectEvents(t, c, share.CLUSEvAuthUserCreated)
	if !isDirty(tr) {
		t.Fatal("the change made during the write is not recorded yet")
	}
	if got := store.storedUsers(t); len(got) != 2 {
		t.Errorf("recorded %d users, want 2 (admin, first)", len(got))
	}
	if err := tr.persistFor(tr.term, false); err != nil {
		t.Fatal(err)
	}
	if isDirty(tr) || len(store.storedUsers(t)) != 3 {
		t.Error("the next write must record it")
	}
}

// The events found by a new leader come out in user-name order, so that the same difference
// always reads the same. Maps are iterated in random order, and only a map with more than eight
// entries shows it reliably.
func TestUserAuditGapEventsAreInUserNameOrder(t *testing.T) {
	admin := testUser("admin", "admin", testSaltedHash)
	store := newFakeAuditStore()
	store.snapshot = snapshotOf(t, admin)
	store.setUser(admin, nextRev())

	var want []string
	for i := 0; i < 24; i++ {
		name := string(rune('a'+(i*7)%24)) + "-user" // inserted out of order
		store.setUser(testUser(name, "reader", testSaltedHash), nextRev())
		want = append(want, name)
	}
	sort.Strings(want)

	tr, c := newRawTracker(store)
	startLeader(t, tr)
	got := c.take()
	if len(got) != len(want) {
		t.Fatalf("got %d events, want %d", len(got), len(want))
	}
	for i, name := range want {
		if !strings.Contains(got[i].msg, `"`+name+`"`) {
			t.Fatalf("event %d is %q, want the one for %q", i, got[i].msg, name)
		}
	}
}

// A delete delivered after the user was re-created carries an older revision than the one the
// record already holds: it must not remove the re-created user.
func TestUserAuditLateDeleteIgnored(t *testing.T) {
	store := newFakeAuditStore()
	rev1 := nextRev()
	store.setUser(testUser("u1", "admin", testSaltedHash), rev1)

	tr, c := newRawTracker(store)
	term := tr.beginTerm()
	if err := tr.reconcile(term); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if n := c.count(); n != 0 {
		t.Fatalf("the baseline raised %d events, want 0", n)
	}

	tr.update(cluster.ClusterNotifyDelete, userKey("u1"), nil, rev1)
	expectEvents(t, c, share.CLUSEvAuthUserDeleted)

	// the user is re-created at a newer revision
	rev2 := nextRev()
	recreated := testUser("u1", "writer", testSaltedHash)
	store.setUser(recreated, rev2)
	b, err := json.Marshal(recreated)
	if err != nil {
		t.Fatal(err)
	}
	tr.update(cluster.ClusterNotifyModify, userKey("u1"), b, rev2)
	expectEvents(t, c, share.CLUSEvAuthUserCreated)

	// the delete arrives again, late, with the old revision: it must be ignored
	tr.update(cluster.ClusterNotifyDelete, userKey("u1"), nil, rev1)
	if n := c.count(); n != 0 {
		t.Errorf("the late delete raised %d events, want 0", n)
	}
	tr.mutex.Lock()
	_, reported := tr.reported["u1"]
	tr.mutex.Unlock()
	if !reported {
		t.Error("the late delete removed the re-created user from the record")
	}
}

// An event that could not be queued is kept back and retried: the record must not be written
// while the event is still missing, so the change is not lost.
func TestUserAuditEmitFailureKeepsRecord(t *testing.T) {
	tr, c, store := newTestTrackerStore(testUser("u1", "admin", testSaltedHash))
	term := tr.term

	c.mutex.Lock()
	c.fail = true
	c.mutex.Unlock()

	put(t, tr, cluster.ClusterNotifyModify, testUser("u1", "writer", testSaltedHash))

	waitFor(t, "the failed event to be kept back", func() bool {
		tr.mutex.Lock()
		defer tr.mutex.Unlock()
		return len(tr.failed) == 1
	})
	if err := tr.persistFor(term, false); err != nil {
		t.Fatalf("persistFor: %v", err)
	}
	if n := store.numSaves(); n != 0 {
		t.Errorf("the record was written %d times while the event was still missing", n)
	}

	c.mutex.Lock()
	c.fail = false
	c.mutex.Unlock()
	waitFor(t, "the retry to queue the event", func() bool {
		tr.mutex.Lock()
		defer tr.mutex.Unlock()
		return len(tr.failed) == 0 && c.count() == 1
	})
	expectEvents(t, c, share.CLUSEvAuthUserRoleChanged)
	if err := tr.persistFor(term, false); err != nil {
		t.Fatalf("persistFor: %v", err)
	}
	if n := store.numSaves(); n != 1 {
		t.Errorf("the record was written %d times, want 1", n)
	}
}

// A failed flush keeps the record: the record must never be written ahead of the events.
func TestUserAuditFlushFailureKeepsRecord(t *testing.T) {
	store := newFakeAuditStore()
	store.setUser(testUser("u1", "admin", testSaltedHash), nextRev())

	c := &eventCapture{}
	flushFail := false
	tr := newUserAuditTracker(store, c.emit, func() error {
		if flushFail {
			return cluster.ErrQueueFull
		}
		return nil
	})
	tr.saveDelay = -1
	tr.retryDelay = 5 * time.Millisecond
	term := tr.beginTerm()
	if err := tr.reconcile(term); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	put(t, tr, cluster.ClusterNotifyModify, testUser("u1", "writer", testSaltedHash))

	flushFail = true
	if err := tr.persistFor(term, false); err == nil {
		t.Fatal("persistFor did not report the flush failure")
	}
	if n := store.numSaves(); n != 0 {
		t.Errorf("the record was written %d times although the flush failed", n)
	}

	flushFail = false
	if err := tr.persistFor(term, false); err != nil {
		t.Fatalf("persistFor: %v", err)
	}
	if n := store.numSaves(); n != 1 {
		t.Errorf("the record was written %d times, want 1", n)
	}
	expectEvents(t, c, share.CLUSEvAuthUserRoleChanged)
}
