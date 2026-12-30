package kv

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/neuvector/neuvector/controller/access"
	"github.com/neuvector/neuvector/controller/common"
	"github.com/neuvector/neuvector/share"
	"github.com/neuvector/neuvector/share/cluster"
)

type mockLock struct {
}

func (l *mockLock) Lock(stopCh <-chan struct{}) (<-chan struct{}, error) {
	var ch <-chan struct{}
	return ch, nil
}

func (l *mockLock) Unlock() error {
	return nil
}

func (l *mockLock) Key() string {
	return ""
}

func (l *mockLock) SessionID() string {
	return "mock"
}

// --

type MockCluster struct {
	ClusterHelper

	mu sync.RWMutex // Protects all fields below

	sysconfig            share.CLUSSystemConfig
	customrolesCluster   map[string]*share.CLUSUserRole
	activePwdProfileName string
	pwdProfileCluster    map[string]*share.CLUSPwdProfile
	usersCluster         map[string]*share.CLUSUser
	apikeysCluster       map[string]*share.CLUSApikey
	serversCluster       map[string]*share.CLUSServer
	registries           map[string]*share.CLUSRegistryConfig

	rulesCluster map[uint32]*share.CLUSPolicyRule
	rulesHead    []*share.CLUSRuleHead
	ruleRev      uint64

	groupsCluster map[string]*share.CLUSGroup

	complianceProfiles map[string]*share.CLUSComplianceProfile

	awsCloudResource map[string]*share.CLUSAwsResource
	awsProjectCfg    map[string]*share.CLUSAwsProjectCfg

	ScanSums map[string]*share.CLUSRegistryImageSummary
	ScanRpts map[string]*share.CLUSScanReport
	scanRevs map[string]uint64

	// AcquireLockErr, when set, fails AcquireLock.
	AcquireLockErr error

	// PutRegistryReportErr, when set, fails PutRegistryImageSummaryAndReport without storing anything.
	PutRegistryReportErr error

	// GetScanReportErr, when set, makes every scan report unreadable.
	GetScanReportErr error

	// DeleteRegistryReportErr, when set, fails DeleteRegistryImageSummaryAndReport.
	DeleteRegistryReportErr error

	// PutRegistrySummaryErr, when set, fails PutRegistryImageSummary without storing anything.
	PutRegistrySummaryErr error

	DeletePolicyRuleCount uint

	FedMembership share.CLUSFedMembership

	mockKvRoleConfigUpdateFunc   MockKvConfigUpdateFunc
	mockKvSystemConfigUpdateFunc MockKvConfigUpdateFunc
	kv                           map[string]string

	id           string
	scanners     map[string]*share.CLUSScanner
	creditOwners map[string]map[string]int
}

func (m *MockCluster) Init(rules []*share.CLUSPolicyRule, groups []*share.CLUSGroup) {
	clusHelper = m

	m.rulesCluster = make(map[uint32]*share.CLUSPolicyRule)
	m.groupsCluster = make(map[string]*share.CLUSGroup)

	for _, r := range rules {
		cr := *r
		m.rulesCluster[r.ID] = &cr
		//m.rulesHead = append(m.rulesHead, &share.CLUSRuleHead{r.ID, r.CfgType, r.GroundRule})
		m.rulesHead = append(m.rulesHead, &share.CLUSRuleHead{ID: r.ID, CfgType: r.CfgType})
	}
	for _, g := range groups {
		cg := *g
		m.groupsCluster[g.Name] = &cg
	}

	m.customrolesCluster = make(map[string]*share.CLUSUserRole)
	m.pwdProfileCluster = make(map[string]*share.CLUSPwdProfile)
	m.activePwdProfileName = share.CLUSDefPwdProfileName
	m.usersCluster = make(map[string]*share.CLUSUser)
	m.apikeysCluster = make(map[string]*share.CLUSApikey)
	m.serversCluster = make(map[string]*share.CLUSServer)
	m.registries = make(map[string]*share.CLUSRegistryConfig)

	m.ScanSums = make(map[string]*share.CLUSRegistryImageSummary, 0)
	m.ScanRpts = make(map[string]*share.CLUSScanReport, 0)

	m.complianceProfiles = map[string]*share.CLUSComplianceProfile{
		"default": {
			Name:          "default",
			DisableSystem: false,
			Entries:       make(map[string]share.CLUSComplianceProfileEntry),
		},
	}

	m.awsCloudResource = make(map[string]*share.CLUSAwsResource)
	m.awsProjectCfg = make(map[string]*share.CLUSAwsProjectCfg)
	m.kv = make(map[string]string)
	m.creditOwners = make(map[string]map[string]int)

	m.scanners = make(map[string]*share.CLUSScanner)
	m.id = "host-1"
}

func (m *MockCluster) AcquireLock(key string, wait time.Duration, opts ...cluster.LockOptions) (cluster.LockInterface, error) {
	if m.AcquireLockErr != nil {
		return nil, m.AcquireLockErr
	}
	return &mockLock{}, nil
}

func (m *MockCluster) SetID(id string) {
	m.id = id
}

func (m *MockCluster) ReleaseLock(lock cluster.LockInterface) {
}

func (m *MockCluster) GetInstallationID() (string, error) {
	return "de05813de8ef2a7dc9858394ae06ae4b", nil
}

func (m *MockCluster) GetFedMembership() *share.CLUSFedMembership {
	return &m.FedMembership
}

func (m *MockCluster) GetAllCustomRoles(acc *access.AccessControl) map[string]*share.CLUSUserRole {
	return m.customrolesCluster
}

func (m *MockCluster) GetCustomRoleRev(name string, acc *access.AccessControl) (*share.CLUSUserRole, uint64, error) {
	if role, ok := m.customrolesCluster[name]; ok {
		return role, 0, nil
	}
	return nil, 0, common.ErrObjectNotFound
}

func (m *MockCluster) PutCustomRoleRev(role *share.CLUSUserRole, rev uint64, acc *access.AccessControl) error {
	m.customrolesCluster[role.Name] = role
	if m.mockKvRoleConfigUpdateFunc != nil {
		if value, err := json.Marshal(*role); err == nil {
			m.mockKvRoleConfigUpdateFunc(cluster.ClusterNotifyModify, share.CLUSUserRoleKey(role.Name), value)
		}
	}

	return nil
}

func (m *MockCluster) CreateCustomRole(role *share.CLUSUserRole, acc *access.AccessControl) error {
	m.customrolesCluster[role.Name] = role
	if m.mockKvRoleConfigUpdateFunc != nil {
		if value, err := json.Marshal(*role); err == nil {
			m.mockKvRoleConfigUpdateFunc(cluster.ClusterNotifyAdd, share.CLUSUserRoleKey(role.Name), value)
		}
	}

	return nil
}

func (m *MockCluster) DeleteCustomRole(name string) error {
	if _, ok := m.customrolesCluster[name]; ok {
		delete(m.customrolesCluster, name)
		if m.mockKvRoleConfigUpdateFunc != nil {
			m.mockKvRoleConfigUpdateFunc(cluster.ClusterNotifyDelete, share.CLUSUserRoleKey(name), nil)
		}
		return nil
	} else {
		return errors.New("Custom role not exist.")
	}
}

func (m *MockCluster) GetAllPwdProfiles(acc *access.AccessControl) map[string]*share.CLUSPwdProfile {
	if !acc.Authorize(&share.CLUSPwdProfile{}, nil) {
		return make(map[string]*share.CLUSPwdProfile)
	}

	return m.pwdProfileCluster
}

func (m *MockCluster) GetPwdProfileRev(name string, acc *access.AccessControl) (*share.CLUSPwdProfile, uint64, error) {
	if profile, ok := m.pwdProfileCluster[name]; ok {
		if !acc.Authorize(profile, nil) {
			return nil, 0, common.ErrObjectAccessDenied
		}
		return profile, 0, nil
	}
	return nil, 0, common.ErrObjectNotFound
}

func (m *MockCluster) PutPwdProfileRev(profile *share.CLUSPwdProfile, rev uint64) error {
	m.pwdProfileCluster[profile.Name] = profile
	return nil
}

func (m *MockCluster) DeletePwdProfile(name string) error {
	if _, ok := m.pwdProfileCluster[name]; ok {
		delete(m.pwdProfileCluster, name)
		return nil
	} else {
		return errors.New("Password profile not exist.")
	}
}

func (m *MockCluster) GetActivePwdProfileName() string {
	return m.activePwdProfileName
}

func (m *MockCluster) PutActivePwdProfileName(name string) error {
	m.activePwdProfileName = name
	return nil
}

func (m *MockCluster) GetUserRev(fullname string, acc *access.AccessControl) (*share.CLUSUser, uint64, error) {
	if user, ok := m.usersCluster[fullname]; ok {
		// REST code modify the object before writing to the cluster. Create a copy to protect the original data.
		var clone share.CLUSUser
		value, err := json.Marshal(user)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to marshal user: %w", err)
		}
		if err = json.Unmarshal(value, &clone); err != nil {
			return nil, 0, fmt.Errorf("failed to unmarshal user: %w", err)
		}
		if !acc.Authorize(&clone, nil) {
			return nil, 0, common.ErrObjectAccessDenied
		}
		return &clone, 0, nil
	}
	return nil, 0, common.ErrObjectNotFound
}

func (m *MockCluster) GetAllUsers(acc *access.AccessControl) map[string]*share.CLUSUser {
	return m.usersCluster
}

func (m *MockCluster) GetAllUsersNoAuth() map[string]*share.CLUSUser {
	return m.usersCluster
}

func (m *MockCluster) PutUserRev(user *share.CLUSUser, rev uint64) error {
	clone := *user
	m.usersCluster[user.Fullname] = &clone
	return nil
}

func (m *MockCluster) CreateUser(user *share.CLUSUser) error {
	clone := *user
	m.usersCluster[user.Fullname] = &clone
	return nil
}

func (m *MockCluster) DeleteUser(fullname string) error {
	if _, ok := m.usersCluster[fullname]; ok {
		delete(m.usersCluster, fullname)
		return nil
	} else {
		return common.ErrObjectNotFound
	}
}

func (m *MockCluster) GetSystemConfigRev(acc *access.AccessControl) (*share.CLUSSystemConfig, uint64) {
	// Make copy
	cfg := m.sysconfig
	return &cfg, 0
}

func (m *MockCluster) PutSystemConfigRev(conf *share.CLUSSystemConfig, rev uint64) error {
	m.sysconfig = *conf
	if m.mockKvSystemConfigUpdateFunc != nil {
		if value, err := json.Marshal(*conf); err == nil {
			m.mockKvSystemConfigUpdateFunc(cluster.ClusterNotifyModify, share.CLUSConfigSystemKey, value)
		}
	}
	return nil
}

func (m *MockCluster) GetRegistry(name string, acc *access.AccessControl) (*share.CLUSRegistryConfig, uint64, error) {
	if r, ok := m.registries[name]; ok {
		if !acc.Authorize(r, nil) {
			return nil, 0, common.ErrObjectAccessDenied
		}
		return r, 0, nil
	}
	return nil, 0, common.ErrObjectNotFound
}

func (m *MockCluster) GetAllRegistry(scope string) []*share.CLUSRegistryConfig {
	list := make([]*share.CLUSRegistryConfig, 0)
	for _, r := range m.registries {
		list = append(list, r)
	}
	return list
}

func (m *MockCluster) PutRegistry(config *share.CLUSRegistryConfig, rev uint64) error {
	m.registries[config.Name] = config
	return nil
}

func (m *MockCluster) PutRegistryIfNotExist(config *share.CLUSRegistryConfig) error {
	if _, ok := m.registries[config.Name]; ok {
		return common.ErrObjectExists
	}
	return m.PutRegistry(config, 0)
}

func (m *MockCluster) DeleteRegistry(txn *cluster.ClusterTransact, name string) error {
	if _, ok := m.registries[name]; ok {
		delete(m.registries, name)
		return nil
	}
	return common.ErrObjectNotFound
}

func (m *MockCluster) GetAllGroups(scope string, acc *access.AccessControl) map[string]*share.CLUSGroup {
	return m.groupsCluster
}

func (m *MockCluster) DoesGroupExist(name string, acc *access.AccessControl) bool {
	_, ok := m.groupsCluster[name]
	return ok
}

func (m *MockCluster) GetGroup(name string, acc *access.AccessControl) (*share.CLUSGroup, uint64, error) {
	if g, ok := m.groupsCluster[name]; ok {
		return g, 0, nil
	}
	return nil, 0, common.ErrObjectNotFound
}

func (m *MockCluster) PutGroup(group *share.CLUSGroup, create bool) error {
	if _, ok := m.groupsCluster[group.Name]; ok && create {
		return common.ErrObjectExists
	}
	m.groupsCluster[group.Name] = group
	return nil
}

func (m *MockCluster) DeleteGroup(name string) error {
	if _, ok := m.groupsCluster[name]; ok {
		delete(m.groupsCluster, name)
		return nil
	} else {
		return common.ErrObjectNotFound
	}
}

func (m *MockCluster) GetPolicyRuleList() []*share.CLUSRuleHead {
	return m.rulesHead
}

func (m *MockCluster) PutPolicyRuleList(crhs []*share.CLUSRuleHead) error {
	m.rulesHead = crhs
	return nil
}

func (m *MockCluster) PutPolicyRuleListTxn(txn *cluster.ClusterTransact, crhs []*share.CLUSRuleHead) error {
	return m.PutPolicyRuleList(crhs)
}

func (m *MockCluster) GetPolicyRule(id uint32) (*share.CLUSPolicyRule, uint64) {
	if r, ok := m.rulesCluster[id]; ok {
		return r, m.ruleRev
	} else {
		return nil, 0
	}
}

func (m *MockCluster) PutPolicyRule(rule *share.CLUSPolicyRule) error {
	m.rulesCluster[rule.ID] = rule
	return nil
}

func (m *MockCluster) PutPolicyRuleTxn(txn *cluster.ClusterTransact, rule *share.CLUSPolicyRule) error {
	return m.PutPolicyRule(rule)
}

func (m *MockCluster) PutPolicyRuleRev(rule *share.CLUSPolicyRule, rev uint64) error {
	if m.ruleRev == rev {
		m.rulesCluster[rule.ID] = rule
		return nil
	} else {
		return errors.New("Unmatched revision.")
	}
}

func (m *MockCluster) DeletePolicyRule(id uint32) error {
	if _, ok := m.rulesCluster[id]; ok {
		delete(m.rulesCluster, id)
		return nil
	} else {
		return common.ErrObjectNotFound
	}
}

func (m *MockCluster) DeletePolicyRuleTxn(txn *cluster.ClusterTransact, id uint32) error {
	m.DeletePolicyRuleCount++
	return m.DeletePolicyRule(id)
}

func (m *MockCluster) GetAllServers(acc *access.AccessControl) map[string]*share.CLUSServer {
	return m.serversCluster
}

func (m *MockCluster) GetServerRev(name string, acc *access.AccessControl) (*share.CLUSServer, uint64, error) {
	if s, ok := m.serversCluster[name]; ok {
		return s, 0, nil
	}
	return nil, 0, common.ErrObjectNotFound
}

func (m *MockCluster) PutServerRev(server *share.CLUSServer, rev uint64) error {
	m.serversCluster[server.Name] = server
	return nil
}

func (m *MockCluster) PutServerIfNotExist(server *share.CLUSServer) error {
	if _, ok := m.serversCluster[server.Name]; !ok {
		m.serversCluster[server.Name] = server
		return nil
	} else {
		return common.ErrObjectExists
	}
}

func (m *MockCluster) DeleteServer(name string) error {
	delete(m.serversCluster, name)
	return nil
}

func (m *MockCluster) DeleteProcessProfileTxn(txn *cluster.ClusterTransact, group string) error {
	return nil
}

func (m *MockCluster) GetResponseRuleList(policyName string) []*share.CLUSRuleHead {
	return nil
}

func (m *MockCluster) PutRegistryImageSummary(name, id string, sum *share.CLUSRegistryImageSummary) error {
	if m.PutRegistrySummaryErr != nil {
		return m.PutRegistrySummaryErr
	}
	if m.ScanSums == nil {
		m.ScanSums = make(map[string]*share.CLUSRegistryImageSummary)
	}
	if m.scanRevs == nil {
		m.scanRevs = make(map[string]uint64)
	}
	key := share.CLUSRegistryImageStateKey(name, id)
	// Store a copy, like the KV store: callers keep changing their summary.
	c := *sum
	c.Images = slices.Clone(sum.Images)
	m.ScanSums[key] = &c
	m.scanRevs[key]++
	return nil
}

func (m *MockCluster) GetRegistryImageSummaryRev(name, id string) (*share.CLUSRegistryImageSummary, uint64, error) {
	key := share.CLUSRegistryImageStateKey(name, id)
	if sum := m.ScanSums[key]; sum != nil {
		c := *sum
		c.Images = slices.Clone(sum.Images)
		return &c, m.scanRevs[key], nil
	}
	return nil, 0, cluster.ErrKeyNotFound
}

func (m *MockCluster) UpdateRegistryImageTags(name, id, fedRole string, expected, updated *share.CLUSRegistryImageSummary) error {
	if stored := m.ScanSums[share.CLUSRegistryImageStateKey(name, id)]; stored == nil || !sameRegistryImageSummary(expected, stored) {
		return ErrScanReportSuperseded
	}
	return m.PutRegistryImageSummary(name, id, updated)
}

func (m *MockCluster) PutRegistryState(name string, state *share.CLUSRegistryState) error {
	return nil
}

func (m *MockCluster) DeleteRegistryImageSummaryAndReport(name, id, fedRole string, expected *share.CLUSRegistryImageSummary, lock cluster.LockInterface) error {
	if m.DeleteRegistryReportErr != nil {
		return m.DeleteRegistryReportErr
	}
	key := share.CLUSRegistryImageStateKey(name, id)
	if stored := m.ScanSums[key]; expected != nil && (stored == nil || !sameRegistryImageSummary(expected, stored)) {
		return ErrScanReportSuperseded
	}
	delete(m.ScanSums, key)
	delete(m.ScanRpts, share.CLUSRegistryImageDataKey(name, id))
	return nil
}

func (m *MockCluster) UpdateFedRulesRevision(ruleTypes []string) bool {
	return true
}

func (m *MockCluster) GetProcessProfile(group string) *share.CLUSProcessProfile {
	return &share.CLUSProcessProfile{ // fixed content
		Group:        group,
		AlertDisable: false,
		HashEnable:   false,
		Mode:         share.PolicyActionLearn,
		Process: []*share.CLUSProcessProfileEntry{
			{Name: "bash", Path: "/usr/bin/bash", Action: share.PolicyActionAllow},
			{Name: "sleep", Path: "/bin/sleep", Action: share.PolicyActionAllow},
		},
	}
}

func (m *MockCluster) PutProcessProfile(group string, pg *share.CLUSProcessProfile) error {
	return nil
}

func (m *MockCluster) GetAllComplianceProfiles(acc *access.AccessControl) []*share.CLUSComplianceProfile {
	list := make([]*share.CLUSComplianceProfile, 0)
	for _, cp := range m.complianceProfiles {
		list = append(list, cp)
	}
	return list
}

func (m *MockCluster) GetComplianceProfile(name string, acc *access.AccessControl) (*share.CLUSComplianceProfile, uint64, error) {
	if cp, ok := m.complianceProfiles[name]; ok {
		clone := *cp
		return &clone, 0, nil
	}
	return nil, 0, common.ErrObjectNotFound
}

func (m *MockCluster) PutComplianceProfile(cp *share.CLUSComplianceProfile, rev *uint64) error {
	m.complianceProfiles[cp.Name] = cp
	return nil
}

func (m *MockCluster) PutComplianceProfileIfNotExist(cp *share.CLUSComplianceProfile) error {
	if _, ok := m.complianceProfiles[cp.Name]; !ok {
		m.complianceProfiles[cp.Name] = cp
		return nil
	} else {
		return common.ErrObjectExists
	}
}

func (m *MockCluster) SetCacheMockCallback(keyStore string, mockFunc MockKvConfigUpdateFunc) {
	switch keyStore {
	case share.CLUSConfigUserRoleStore:
		m.mockKvRoleConfigUpdateFunc = mockFunc
	case share.CLUSConfigSystemKey:
		m.mockKvSystemConfigUpdateFunc = mockFunc
	}
}

// Scanner-related mock methods
func (m *MockCluster) GetAvailableScanners() []share.CLUSScanner {
	var result []share.CLUSScanner
	for _, scanner := range m.scanners {
		result = append(result, *scanner)
	}
	return result
}

func (m *MockCluster) GetScannerRev(id string) (*share.CLUSScanner, uint64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if scanner, ok := m.scanners[id]; ok {
		return scanner, 0, nil
	}
	return nil, 0, common.ErrObjectNotFound
}

func (m *MockCluster) GetScanner(id string, acc *access.AccessControl) (*share.CLUSScanner, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if scanner, ok := m.scanners[id]; ok {
		clone := *scanner
		if !acc.Authorize(&clone, nil) {
			return nil, common.ErrObjectAccessDenied
		}
		return &clone, nil
	}
	return nil, common.ErrObjectNotFound
}

func (m *MockCluster) PickLeastLoadedScanner() (*share.CLUSScanner, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.scanners) == 0 {
		return nil, share.ErrNoScannerFound
	}

	maxScanCredits := -1
	var selectedScanner *share.CLUSScanner
	for _, scanner := range m.scanners {
		if scanner.ScanCredit <= 0 {
			continue
		}

		// Skip scanners that are at full capacity
		// ScanCredit is the number of assigned tasks, so if it's >= max, scanner is full
		if scanner.ScanCredit > maxScanCredits {
			maxScanCredits = scanner.ScanCredit
			selectedScanner = scanner
		}
	}

	if selectedScanner == nil {
		return nil, share.ErrNoScannerAvailable
	}

	// Increment the scan credit (assign a new task)
	selectedScanner.ScanCredit = max(0, selectedScanner.ScanCredit-1)
	if err := m.TrackCreditAcquisition(m.id, selectedScanner.ID, selectedScanner.MaxConcurrentScansPerScanner, true); err != nil {
		// revert the scan credit
		selectedScanner.ScanCredit = min(selectedScanner.ScanCredit+1, selectedScanner.MaxConcurrentScansPerScanner)
		return nil, err
	}
	return selectedScanner, nil
}

func (m *MockCluster) ReleaseScanCredit(scannerId string, releaseCredit int) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	scanner, ok := m.scanners[scannerId]
	if !ok {
		return common.ErrObjectNotFound
	}

	// Decrement credit (release a task), ensuring it doesn't go below 0
	scanner.ScanCredit = min(scanner.ScanCredit+releaseCredit, scanner.MaxConcurrentScansPerScanner)
	if err := m.TrackCreditAcquisition(m.id, scannerId, scanner.MaxConcurrentScansPerScanner, false); err != nil {
		return err
	}

	return nil
}

// AddScanner adds a scanner to the mock cluster for testing
func (m *MockCluster) AddScanner(scanner *share.CLUSScanner) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.scanners[scanner.ID] = scanner
	return nil
}

// DeleteScanner deletes a scanner from the mock cluster (matches MockCluster interface)
func (m *MockCluster) DeleteScanner(scannerID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.scanners, scannerID)
	return nil
}

// RemoveScanner removes a scanner from the mock cluster for testing
func (m *MockCluster) RemoveScanner(scannerID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.scanners, scannerID)
}

func (m *MockCluster) GetAwsCloudResource(projectName string) (*share.CLUSAwsResource, error) {
	if r, ok := m.awsCloudResource[projectName]; ok {
		clone := *r
		return &clone, nil
	}
	return nil, common.ErrObjectNotFound
}

func (m *MockCluster) GetAwsProjectCfg(projectName string, acc *access.AccessControl) (*share.CLUSAwsProjectCfg, error) {
	if r, ok := m.awsProjectCfg[projectName]; ok {
		clone := *r
		if !acc.Authorize(&clone, nil) {
			return nil, common.ErrObjectAccessDenied
		}
		return &clone, nil
	}
	return nil, common.ErrObjectNotFound
}

func (m *MockCluster) GetAllCustomCheckConfig() map[string]*share.CLUSCustomCheckGroup {
	return make(map[string]*share.CLUSCustomCheckGroup)
}

func (m *MockCluster) PutRegistryImageSummaryAndReport(name, id, fedRole string, sum *share.CLUSRegistryImageSummary, report *share.CLUSScanReport, lock cluster.LockInterface) error {
	return m.PutRegistryImageSummaryAndReportRev(name, id, fedRole, sum, report, lock, nil)
}

func (m *MockCluster) PutRegistryImageSummaryAndReportRev(name, id, fedRole string, sum *share.CLUSRegistryImageSummary, report *share.CLUSScanReport, lock cluster.LockInterface, rev *uint64) error {
	if m.PutRegistryReportErr != nil {
		return m.PutRegistryReportErr
	}
	if rev != nil {
		var currentRev uint64
		key := share.CLUSRegistryImageStateKey(name, id)
		if m.ScanSums[key] != nil {
			currentRev = m.scanRevs[key]
		}
		if *rev != currentRev {
			return ErrScanReportSuperseded
		}
	}
	if err := m.PutRegistryImageSummary(name, id, sum); err != nil {
		return err
	}
	m.ScanRpts[share.CLUSRegistryImageDataKey(name, id)] = report
	return nil
}

func (m *MockCluster) GetRegistryImageSummaryAndReport(name, id string) ([]byte, *share.CLUSScanReport, error) {
	sum, ok := m.ScanSums[share.CLUSRegistryImageStateKey(name, id)]
	if !ok {
		return nil, nil, cluster.ErrKeyNotFound
	}
	report, err := m.ReadScanReport(share.CLUSRegistryImageDataKey(name, id))
	if err != nil {
		return nil, nil, err
	}
	value, err := json.Marshal(sum)
	return value, report, err
}

func (m *MockCluster) ReadScanReport(key string) (*share.CLUSScanReport, error) {
	if m.GetScanReportErr != nil {
		return nil, m.GetScanReportErr
	}
	return m.GetScanReport(key), nil
}

func (m *MockCluster) GetScanReport(key string) *share.CLUSScanReport {
	if m.GetScanReportErr != nil {
		return nil
	}
	if rpt, ok := m.ScanRpts[key]; ok {
		// Return a copy, like decoding from KV: callers clear fields they consumed.
		c := *rpt
		return &c
	} else {
		return nil
	}
}

func (m *MockCluster) GetApikeyRev(fullname string, acc *access.AccessControl) (*share.CLUSApikey, uint64, error) {
	if user, ok := m.apikeysCluster[fullname]; ok {
		// REST code modify the object before writing to the cluster. Create a copy to protect the original data.
		var clone share.CLUSApikey
		value, err := json.Marshal(user)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to marshal apikey: %w", err)
		}
		if err = json.Unmarshal(value, &clone); err != nil {
			return nil, 0, fmt.Errorf("failed to unmarshal apikey: %w", err)
		}
		if !acc.Authorize(&clone, nil) {
			return nil, 0, common.ErrObjectAccessDenied
		}
		return &clone, 0, nil
	}
	return nil, 0, common.ErrObjectNotFound
}

func (m *MockCluster) GetAllApikeysNoAuth() map[string]*share.CLUSApikey {
	return m.apikeysCluster
}

func (m *MockCluster) CreateApikey(apikey *share.CLUSApikey, create bool) error {
	clone := *apikey
	m.apikeysCluster[apikey.Name] = &clone
	return nil
}

func (m *MockCluster) DeleteApikey(name string) error {
	if _, ok := m.apikeysCluster[name]; ok {
		delete(m.apikeysCluster, name)
		return nil
	} else {
		return common.ErrObjectNotFound
	}
}

func (m *MockCluster) PutObjectCert(cn, keyPath, certPath string, cert *share.CLUSX509Cert) error {
	value, err := json.Marshal(cert)
	if err != nil {
		return fmt.Errorf("failed to marshal cert: %w", err)
	}
	m.kv[cn] = string(value)
	return nil
}

func (m *MockCluster) PutObjectCertMemory(cn string, in *share.CLUSX509Cert, out *share.CLUSX509Cert, index uint64) error {
	v, ok := m.kv[cn]
	// Only use existing value when index = 0.
	// When index > 0 => force write.
	if ok && index == 0 {
		if out != nil {
			err := json.Unmarshal([]byte(v), &out)
			if err != nil {
				return err
			}
		}
		return nil
	}
	buf, err := json.Marshal(in)
	if err != nil {
		return err
	}
	m.kv[cn] = string(buf)
	if out != nil {
		*out = *in
	}
	return nil
}

func (m *MockCluster) GetObjectCertRev(cn string) (*share.CLUSX509Cert, uint64, error) {
	out := share.CLUSX509Cert{}
	v, ok := m.kv[cn]
	if !ok {
		return nil, 0, common.ErrObjectNotFound
	}
	err := json.Unmarshal([]byte(v), &out)
	if err != nil {
		return nil, 0, errors.New("failed to unmarshal")
	}
	return &out, 1, nil
}

func (m *MockCluster) GetCreditOwners(controllerId string) map[string]int {
	return m.creditOwners[controllerId]
}

func (m *MockCluster) TrackCreditAcquisition(controllerId, scannerID string, maxConcurrentScansPerScanner int, acquire bool) error {
	// Initialize the map if it doesn't exist
	if m.creditOwners[controllerId] == nil {
		m.creditOwners[controllerId] = make(map[string]int)
	}
	scanners := m.creditOwners[controllerId]

	if acquire {
		scanners[scannerID] = min(scanners[scannerID]+1, maxConcurrentScansPerScanner)
	} else {
		scanners[scannerID] = max(scanners[scannerID]-1, 0)
	}

	return nil
}

// RecoverOrphanedCredits implements the ClusterHelper interface
// It simulates recovering orphaned credits when a controller fails
func (m *MockCluster) RecoverOrphanedCredits(controllerId string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	scanners, ok := m.creditOwners[controllerId]
	if !ok {
		return nil
	}

	// Return the ownership to the scanner
	for scannerId, releaseCredit := range scanners {
		// Avoid deadlock by unlocking the mutex before calling ReleaseScanCredit
		scanner, ok := m.scanners[scannerId]
		if !ok {
			continue
		}

		// Decrement credit (release a task), ensuring it doesn't go below 0
		scanner.ScanCredit = min(scanner.ScanCredit+releaseCredit, scanner.MaxConcurrentScansPerScanner)
	}

	// Delete the orphaned credit ownership record (simulating cluster.Delete)
	delete(m.creditOwners, controllerId)
	return nil
}
