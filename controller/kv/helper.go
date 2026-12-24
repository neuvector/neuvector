package kv

import (
	"bytes"
	"cmp"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/neuvector/neuvector/controller/access"
	"github.com/neuvector/neuvector/controller/api"
	"github.com/neuvector/neuvector/controller/common"
	admission "github.com/neuvector/neuvector/controller/nvk8sapi/nvvalidatewebhookcfg"
	"github.com/neuvector/neuvector/controller/resource"
	"github.com/neuvector/neuvector/share"
	"github.com/neuvector/neuvector/share/cluster"
	"github.com/neuvector/neuvector/share/container"
	"github.com/neuvector/neuvector/share/utils"
)

const (
	InstallationCacheTTL = time.Minute * 30
)

type CreditAction int

const (
	CreditActionAcquire CreditAction = iota
	CreditActionRelease
)

type MockKvConfigUpdateFunc func(nType cluster.ClusterNotifyType, key string, value []byte)

type LogEventFunc func(share.TLogEvent, time.Time, int, string)

type ClusterHelper interface {
	// AcquireLock acquires a distributed lock. An optional cluster.LockOptions
	// overrides defaults; omit entirely to use driver defaults.
	AcquireLock(key string, wait time.Duration, opts ...cluster.LockOptions) (cluster.LockInterface, error)
	ReleaseLock(cluster.LockInterface)

	UpgradeClusterKV(version string) (verUpdated bool)
	UpgradeClusterImport(ver *share.CLUSCtrlVersion)
	FixMissingClusterKV()

	GetInstallationID() (string, error)

	GetAllControllers() ([]*share.CLUSController, error)
	GetAllEnforcers() []*share.CLUSAgent

	SetCtrlState(key string) error
	UnsetCtrlState(key string)
	GetCtrlState(key string) bool

	GetSystemConfigRev(acc *access.AccessControl) (*share.CLUSSystemConfig, uint64)
	PutSystemConfigRev(conf *share.CLUSSystemConfig, rev uint64) error
	GetScanConfigRev(acc *access.AccessControl) (*share.CLUSScanConfig, uint64)
	GetFedSystemConfigRev(acc *access.AccessControl) (*share.CLUSSystemConfig, uint64)
	PutFedSystemConfigRev(conf *share.CLUSSystemConfig, rev uint64) error

	GetDomain(name string, acc *access.AccessControl) (*share.CLUSDomain, uint64, error)
	PutDomain(cd *share.CLUSDomain, rev *uint64) error
	PutDomainIfNotExist(cd *share.CLUSDomain) error
	DeleteDomain(name string) error

	GetAllLearnedGroups(acc *access.AccessControl) map[string]*share.CLUSGroup
	GetAllGroups(scope string, acc *access.AccessControl) map[string]*share.CLUSGroup
	GetAllGroupNames(scope string) utils.Set
	GetGroup(name string, acc *access.AccessControl) (*share.CLUSGroup, uint64, error)
	PutGroup(group *share.CLUSGroup, create bool) error
	PutGroupRev(group *share.CLUSGroup, rev uint64) error
	PutGroupTxn(txn *cluster.ClusterTransact, group *share.CLUSGroup) error
	DeleteGroup(name string) error
	DeleteGroupTxn(txn *cluster.ClusterTransact, name string)

	GetPolicyRuleList() []*share.CLUSRuleHead
	PutPolicyRuleList(crhs []*share.CLUSRuleHead) error
	PutPolicyRuleListTxn(txn *cluster.ClusterTransact, crhs []*share.CLUSRuleHead) error
	PutPolicyRuleListZip(key string, array []byte) error
	GetPolicyRule(id uint32) (*share.CLUSPolicyRule, uint64)
	PutPolicyRule(rule *share.CLUSPolicyRule) error
	PutPolicyRuleTxn(txn *cluster.ClusterTransact, rule *share.CLUSPolicyRule) error
	PutPolicyRuleRev(rule *share.CLUSPolicyRule, rev uint64) error
	DeletePolicyRule(id uint32) error

	// This function cannot return an error, as there is no possibility for one to occur.
	// However, we retain the error return type to accommodate the mock dependency.
	DeletePolicyRuleTxn(txn *cluster.ClusterTransact, id uint32) error
	PutPolicyVer(s *share.CLUSGroupIPPolicyVer) error
	PutPolicyVerNode(s *share.CLUSGroupIPPolicyVer) error
	PutDlpVer(s *share.CLUSDlpRuleVer) error

	GetResponseRuleList(policyName string) []*share.CLUSRuleHead
	PutResponseRuleList(policyName string, crhs []*share.CLUSRuleHead) error
	PutResponseRuleListTxn(policyName string, txn *cluster.ClusterTransact, crhs []*share.CLUSRuleHead) error
	GetResponseRule(policyName string, id uint32) (*share.CLUSResponseRule, uint64)
	PutResponseRule(policyName string, rule *share.CLUSResponseRule) error
	PutResponseRuleTxn(policyName string, txn *cluster.ClusterTransact, rule *share.CLUSResponseRule) error
	PutResponseRuleRev(policyName string, rule *share.CLUSResponseRule, rev uint64) error
	DeleteResponseRule(policyName string, id uint32) error
	DeleteResponseRuleTxn(policyName string, txn *cluster.ClusterTransact, id uint32)

	GetAllServers(acc *access.AccessControl) map[string]*share.CLUSServer
	GetServerRev(name string, acc *access.AccessControl) (*share.CLUSServer, uint64, error)
	PutServerRev(server *share.CLUSServer, rev uint64) error
	PutServerIfNotExist(server *share.CLUSServer) error
	DeleteServer(name string) error

	GetAllUsers(acc *access.AccessControl) map[string]*share.CLUSUser
	GetAllUsersNoAuth() map[string]*share.CLUSUser
	GetUserRev(fullname string, acc *access.AccessControl) (*share.CLUSUser, uint64, error)
	PutUserRev(user *share.CLUSUser, rev uint64) error
	PutUser(user *share.CLUSUser) error
	CreateUser(user *share.CLUSUser) error
	DeleteUser(fullname string) error

	GetApikeyRev(name string, acc *access.AccessControl) (*share.CLUSApikey, uint64, error)
	CreateApikey(apikey *share.CLUSApikey, create bool) error
	GetAllApikeysNoAuth() map[string]*share.CLUSApikey
	DeleteApikey(name string) error

	GetProcessProfile(group string) *share.CLUSProcessProfile
	PutProcessProfile(group string, pg *share.CLUSProcessProfile) error
	PutProcessProfileTxn(txn *cluster.ClusterTransact, group string, pg *share.CLUSProcessProfile) error
	PutProcessProfileIfNotExist(group string, pg *share.CLUSProcessProfile) error
	DeleteProcessProfileTxn(txn *cluster.ClusterTransact, group string) error
	GetAllProcessProfileSubKeys(scope string) utils.Set

	GetScanner(id string, acc *access.AccessControl) (*share.CLUSScanner, error)
	GetAllScanner(acc *access.AccessControl) []*share.CLUSScanner
	PutScannerTxn(txn *cluster.ClusterTransact, s *share.CLUSScanner) error
	DeleteScanner(id string) error
	GetScannerStats(id string) (*share.CLUSScannerStats, error)
	CreateScannerStats(id string) error
	PutScannerStats(id string, objType share.ScanObjectType, result *share.ScanResult) error
	// IterateScannerDB calls fn for each consul slot under store, one at a time.
	// Each slot is eligible for GC after fn returns. Returns the total CVE entry count.
	IterateScannerDB(store string, fn func(*share.CLUSScannerDB) error) (int, error)

	// InitCreditOwners initializes the scan credit owners for the cluster.
	InitCreditOwners() error

	// GetAvailableScanners returns a list of all available scanners.
	// Expected outcome: []*share.CLUSScanner representing all registered scanners in the cluster.
	GetAvailableScanners() []share.CLUSScanner

	// PickLeastLoadedScanner selects the scanner with the least active tasks, scanCredit means the number of available tasks, the scanner with the most scanCredit will be selected.
	// Expected outcome: The least loaded scanner or an error if none are available.
	PickLeastLoadedScanner() (*share.CLUSScanner, error)

	// ReleaseScanCredit releases a scan credit for a specific scanner, identified by scannerId.
	// Expected outcome: Return an error if the release fails, or nil on success.
	ReleaseScanCredit(scannerId string, releaseCredit int) error

	// RecoverOrphanedCredits releases the ownership of a scan credit for a specific controller, identified by controllerId.
	RecoverOrphanedCredits(controllerId string) error

	// GetScannerRev retrieves a scanner along with its revision number for internal operations without authentication checks.
	// Expected outcome: The scanner and its revision number or an error if retrieval fails.
	GetScannerRev(id string) (*share.CLUSScanner, uint64, error)
	GetScanReport(key string) *share.CLUSScanReport
	ReadScanReport(key string) (*share.CLUSScanReport, error)
	GetScanState(key string) *share.CLUSScanState

	GetAllComplianceProfiles(acc *access.AccessControl) []*share.CLUSComplianceProfile
	GetComplianceProfile(name string, acc *access.AccessControl) (*share.CLUSComplianceProfile, uint64, error)
	PutComplianceProfile(cp *share.CLUSComplianceProfile, rev *uint64) error
	PutComplianceProfileIfNotExist(cp *share.CLUSComplianceProfile) error

	GetAllVulnerabilityProfiles(acc *access.AccessControl) []*share.CLUSVulnerabilityProfile
	GetVulnerabilityProfile(name string, acc *access.AccessControl) (*share.CLUSVulnerabilityProfile, uint64, error)
	PutVulnerabilityProfile(cp *share.CLUSVulnerabilityProfile, rev *uint64) error
	PutVulnerabilityProfileIfNotExist(cp *share.CLUSVulnerabilityProfile) error

	GetRegistry(name string, acc *access.AccessControl) (*share.CLUSRegistryConfig, uint64, error)
	GetAllRegistry(scope string) []*share.CLUSRegistryConfig
	PutRegistry(config *share.CLUSRegistryConfig, rev uint64) error
	PutRegistryIfNotExist(config *share.CLUSRegistryConfig) error
	DeleteRegistry(txn *cluster.ClusterTransact, name string) error
	DeleteRegistryKeys(name string) error
	PutRegistryState(name string, state *share.CLUSRegistryState) error
	GetRegistryState(name string) *share.CLUSRegistryState
	PutRegistryImageSummary(name, id string, sum *share.CLUSRegistryImageSummary) error
	GetRegistryImageSummary(name, id string) *share.CLUSRegistryImageSummary
	PutRegistryImageSummaryAndReport(name, id, fedRole string, sum *share.CLUSRegistryImageSummary, report *share.CLUSScanReport, failed *share.CLUSRegistryImageSummary) error
	DeleteRegistryImageSummaryAndReport(name, id, fedRole string) error
	UpdateFedScanDataRevisions(regOp, scanDataOp, regName, id string) error
	GetFedScanRevisions() (share.CLUSFedScanRevisions, uint64, error)
	PutFedScanRevisions(scanRevs *share.CLUSFedScanRevisions, rev *uint64) error

	GetAllFileMonitorProfile() map[string]*share.CLUSFileMonitorProfile
	GetAllFileMonitorProfileSubKeys(scope string) utils.Set
	GetFileMonitorProfile(name string) (*share.CLUSFileMonitorProfile, uint64)
	PutFileMonitorProfile(name string, conf *share.CLUSFileMonitorProfile, rev uint64) error
	PutFileMonitorProfileIfNotExist(name string, conf *share.CLUSFileMonitorProfile) error
	PutFileMonitorProfileTxn(txn *cluster.ClusterTransact, name string, conf *share.CLUSFileMonitorProfile) error
	DeleteFileMonitorTxn(txn *cluster.ClusterTransact, name string) error

	GetAdmissionCertRev(svcName string) (*share.CLUSAdmissionCertCloaked, uint64) // obsolete
	GetObjectCertRev(cn string) (*share.CLUSX509Cert, uint64, error)
	PutObjectCert(cn, keyPath, certPath string, cert *share.CLUSX509Cert) error
	PutObjectCertMemory(cn string, in *share.CLUSX509Cert, out *share.CLUSX509Cert, index uint64) error
	GetAdmissionStateRev(svcName string) (*share.CLUSAdmissionState, uint64)
	PutAdmissionRule(admType, ruleType string, rule *share.CLUSAdmissionRule) error
	PutAdmissionStateRev(svcName string, state *share.CLUSAdmissionState, rev uint64) error
	GetAdmissionRuleList(admType, ruleType string) ([]*share.CLUSRuleHead, error)
	PutAdmissionRuleList(admType, ruleType string, crhs []*share.CLUSRuleHead) error
	GetAdmissionRule(admType, ruleType string, id uint32) *share.CLUSAdmissionRule
	DeleteAdmissionRule(admType, ruleType string, id uint32) error
	GetAdmissionStatsRev() (*share.CLUSAdmissionStats, uint64)
	PutAdmissionStatsRev(stats *share.CLUSAdmissionStats, rev uint64) error
	// transaction APIs:
	PutAdmissionRuleTxn(txn *cluster.ClusterTransact, admType, ruleType string, rule *share.CLUSAdmissionRule) error
	PutAdmissionRuleListTxn(txn *cluster.ClusterTransact, admType, ruleType string, crhs []*share.CLUSRuleHead) error
	DeleteAdmissionRuleTxn(txn *cluster.ClusterTransact, admType, ruleType string, id uint32)

	GetFileAccessRule(name string) (*share.CLUSFileAccessRule, uint64)
	PutFileAccessRule(name string, conf *share.CLUSFileAccessRule, rev uint64) error
	PutFileAccessRuleIfNotExist(name string, conf *share.CLUSFileAccessRule) error
	PutFileAccessRuleTxn(txn *cluster.ClusterTransact, name string, conf *share.CLUSFileAccessRule) error
	DeleteFileAccessRule(name string) error
	DeleteFileAccessRuleTxn(txn *cluster.ClusterTransact, name string)
	GetAllFileAccessRuleSubKeys(scope string) utils.Set
	GetCrdSecurityRuleRecord(crdKind, crdName string) *share.CLUSCrdSecurityRule
	PutCrdSecurityRuleRecord(crdKind, crdName string, rule *share.CLUSCrdSecurityRule) error
	DeleteCrdSecurityRuleRecord(crdKind, crdName string) error
	GetCrdSecurityRuleRecordList(crdKind string) map[string]*share.CLUSCrdSecurityRule

	GetFedMembership() *share.CLUSFedMembership
	PutFedMembership(s *share.CLUSFedMembership) error
	GetFedJointClusterList() *share.CLUSFedJoinedClusterList
	PutFedJointClusterList(list *share.CLUSFedJoinedClusterList) error
	PutFedJointClusterStatus(id string, status *share.CLUSFedClusterStatus) error
	DeleteFedJointClusterStatus(id string) error
	GetFedJointCluster(id string) *share.CLUSFedJointClusterInfo
	PutFedJointCluster(jointCluster *share.CLUSFedJointClusterInfo) error
	DeleteFedJointCluster(id string) error
	GetFedRulesRevisionRev() (*share.CLUSFedRulesRevision, uint64)
	UpdateFedRulesRevision(ruleTypes []string) bool
	PutFedRulesRevision(txn *cluster.ClusterTransact, settings *share.CLUSFedRulesRevision) error
	FedTriggerInstantPingPoll(cmd, fullPolling uint32)
	ConfigFedRole(userName, role string, acc *access.AccessControl) error
	GetFedSettings() share.CLUSFedSettings
	PutFedSettings(txn *cluster.ClusterTransact, cfg share.CLUSFedSettings) error

	GetDlpSensor(name string) *share.CLUSDlpSensor
	GetAllDlpSensors() []*share.CLUSDlpSensor
	PutDlpSensor(sensor *share.CLUSDlpSensor, create bool) error
	PutDlpSensorTxn(txn *cluster.ClusterTransact, sensor *share.CLUSDlpSensor) error
	DeleteDlpSensor(name string) error
	DeleteDlpSensorTxn(txn *cluster.ClusterTransact, name string)
	GetDlpGroup(group string) *share.CLUSDlpGroup
	GetAllDlpGroups() []*share.CLUSDlpGroup
	PutDlpGroup(group *share.CLUSDlpGroup, create bool) error
	PutDlpGroupTxn(txn *cluster.ClusterTransact, group *share.CLUSDlpGroup) error
	DeleteDlpGroup(txn *cluster.ClusterTransact, group string) error

	GetWafSensor(name string) *share.CLUSWafSensor
	GetAllWafSensors() []*share.CLUSWafSensor
	PutWafSensor(sensor *share.CLUSWafSensor, create bool) error
	PutWafSensorTxn(txn *cluster.ClusterTransact, sensor *share.CLUSWafSensor) error
	DeleteWafSensor(name string) error
	DeleteWafSensorTxn(txn *cluster.ClusterTransact, name string)
	GetWafGroup(group string) *share.CLUSWafGroup
	GetAllWafGroups() []*share.CLUSWafGroup
	PutWafGroup(group *share.CLUSWafGroup, create bool) error
	PutWafGroupTxn(txn *cluster.ClusterTransact, group *share.CLUSWafGroup) error
	DeleteWafGroup(txn *cluster.ClusterTransact, group string) error

	GetCustomCheckConfig(name string) (*share.CLUSCustomCheckGroup, uint64)
	GetAllCustomCheckConfig() map[string]*share.CLUSCustomCheckGroup
	PutCustomCheckConfig(name string, conf *share.CLUSCustomCheckGroup, rev uint64) error
	DeleteCustomCheckConfig(txn *cluster.ClusterTransact, name string) error

	GetCrdRecord(name string) *share.CLUSCrdRecord
	PutCrdRecord(record *share.CLUSCrdRecord, name string) error
	DeleteCrdRecord(string) error
	GetCrdEventQueue() *share.CLUSCrdEventRecord
	PutCrdEventQueue(record *share.CLUSCrdEventRecord) error
	GetCrdEventQueueCount() int

	GetAwsCloudResource(projectName string) (*share.CLUSAwsResource, error)
	PutAwsCloudResource(project *share.CLUSAwsResource) error
	DeleteAwsCloudResource(projectName string) error
	GetAwsLambda(project, region, funcName string) *share.CLUSAwsFuncScanOutputList
	PutAwsLambda(project, region, funcName string, output *share.CLUSAwsFuncScanOutputList) error
	DeleteAwsLambda(project, region, funcName string) error
	DeleteAwsProjectCfg(projectName string) error
	GetAwsProjectCfg(projectName string, acc *access.AccessControl) (*share.CLUSAwsProjectCfg, error)
	PutAwsProjectCfg(projectName string, record *share.CLUSAwsProjectCfg) error
	// custom roles
	GetAllCustomRoles(acc *access.AccessControl) map[string]*share.CLUSUserRole
	GetCustomRoleRev(name string, acc *access.AccessControl) (*share.CLUSUserRole, uint64, error)
	PutCustomRoleRev(user *share.CLUSUserRole, rev uint64, acc *access.AccessControl) error
	CreateCustomRole(user *share.CLUSUserRole, acc *access.AccessControl) error
	DeleteCustomRole(name string) error

	//
	DuplicateNetworkKey(key string, value []byte) error
	DuplicateNetworkKeyTxn(txn *cluster.ClusterTransact, key string, value []byte) error
	RestoreNetworkKeys()
	DuplicateNetworkSystemKeyTxn(txn *cluster.ClusterTransact, key string, value []byte) error

	// password profile
	GetAllPwdProfiles(acc *access.AccessControl) map[string]*share.CLUSPwdProfile
	GetPwdProfileRev(name string, acc *access.AccessControl) (*share.CLUSPwdProfile, uint64, error)
	PutPwdProfileRev(profile *share.CLUSPwdProfile, rev uint64) error
	DeletePwdProfile(name string) error
	GetActivePwdProfileName() string
	PutActivePwdProfileName(name string) error

	// import task
	GetImportTask() (share.CLUSImportTask, error)
	PutImportTask(importTask *share.CLUSImportTask) error

	// sigstore verification
	CreateSigstoreRootOfTrust(rootOfTrust *share.CLUSSigstoreRootOfTrust, txn *cluster.ClusterTransact) error
	UpdateSigstoreRootOfTrust(rootOfTrust *share.CLUSSigstoreRootOfTrust, txn *cluster.ClusterTransact, rev *uint64) error
	GetSigstoreRootOfTrust(rootName string) (*share.CLUSSigstoreRootOfTrust, *uint64, error)
	DeleteSigstoreRootOfTrust(rootName string) error
	GetAllSigstoreRootsOfTrust() (rootOfTrust []*share.CLUSSigstoreRootOfTrust, err error)
	CreateSigstoreVerifier(rootName string, verifier *share.CLUSSigstoreVerifier, txn *cluster.ClusterTransact) error
	UpdateSigstoreVerifier(rootName string, verifier *share.CLUSSigstoreVerifier, txn *cluster.ClusterTransact, rev *uint64) error
	GetSigstoreVerifier(rootName string, verifierName string) (*share.CLUSSigstoreVerifier, *uint64, error)
	DeleteSigstoreVerifier(rootName string, verifierName string) error
	GetAllSigstoreVerifiersForRoot(rootName string) ([]*share.CLUSSigstoreVerifier, error)
	PutSigstoreTimestamp(txn *cluster.ClusterTransact, rev *uint64) error
	GetSigstoreTimestamp() (string, *uint64, error)
	CreateQuerySessionRequest(qsr *api.QuerySessionRequest) error
	DeleteQuerySessionRequest(queryID string)

	// mock for unittest
	SetCacheMockCallback(keyStore string, mockFunc MockKvConfigUpdateFunc)
}

var (
	installationID           string
	installationIDLastUpdate time.Time
	installationIDLock       sync.RWMutex
)

type clusterHelper struct {
	id                   string
	version              string
	persist              bool
	keyRotationDuration  time.Duration
	maxScanCreditRetries int
}

var clusHelperImpl *clusterHelper
var clusHelper ClusterHelper

func newClusterHelper(id, version string, persist bool, keyRotationDuration time.Duration) ClusterHelper {
	clusHelperImpl = new(clusterHelper)
	clusHelperImpl.id = id
	clusHelperImpl.version = version
	clusHelperImpl.persist = persist
	clusHelperImpl.keyRotationDuration = keyRotationDuration

	maxScanCreditRetries := 10
	if os.Getenv("MAX_CLUSTER_OPERATION_RETRIES") != "" {
		retries, err := strconv.Atoi(os.Getenv("MAX_CLUSTER_OPERATION_RETRIES"))
		if err != nil {
			log.WithFields(log.Fields{"error": err}).Error("Failed to parse MAX_CLUSTER_OPERATION_RETRIES as int")
		} else {
			maxScanCreditRetries = retries
		}
	}
	clusHelperImpl.maxScanCreditRetries = maxScanCreditRetries

	return clusHelperImpl
}

func GetClusterHelper() ClusterHelper {
	return clusHelperImpl
}

func SetNextKeyRotationTime(keyRotationDuration time.Duration) error {
	var err error
	var nextRotationTime int64

	key := share.CLUSNextKeyRotationTSKey
	nextRotationTime = time.Now().Add(keyRotationDuration).Unix()
	nextValue := fmt.Sprintf("%d", nextRotationTime)
	if err = cluster.Put(key, []byte(nextValue)); err != nil {
		log.WithFields(log.Fields{"err": err}).Error()
	} else {
		log.WithFields(log.Fields{"nextRotationTime": nextRotationTime}).Info()
	}

	return err
}

func nvJsonUnmarshal(key string, data []byte, v any) error {
	if v == nil {
		return fmt.Errorf("nil target")
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("failed to unmarshal key %q: %w", key, err)
	}
	return nil
}

// for switching from fixed default key to variant DEK.
// [1]. If there is cloaked-by-fixed-default-key field in the json object represented by parameter 'data':
// 1-1. 'data' is unmarshalled to 'obj' and cloaked-by-fixed-default-key fields are decrypted with the fixed default key
// 1-2. 'obj' is marshalled to 'data' and sensitive fields are encrypted with variant DEK (no change on 'obj')
// 1-3. 'data' is json unmarshalled to 'obj' (i.e. keep sensitive fields cloaked-by-DEK in 'obj')
// [2]. If no field is cloaked by the fixed default key in the json object represented by parameter 'data', this function is equivalent to nvJsonUnmarshal()
//
// parameters:
// 1. key:  kv key
// 2. data: kv value
// 3. obj:  pointer of the object for json unmarshalling.
// when this function returns, sensitive fields in 'obj' are encrypted by DEK
func nvJsonUnmarshalReEncrypt(key string, data []byte, obj any) (bool, utils.Set, error) {
	if !common.IsDEKSeedAvailable() {
		// Suppress error: re-encrypt is unavailable; best-effort unmarshal, caller proceeds with zero-value obj on failure
		if err := nvJsonUnmarshal(key, data, obj); err != nil {
			log.WithError(err).Warn("Failed to unmarshal JSON")
		}
		return false, nil, nil
	}

	if obj == nil {
		err := fmt.Errorf("nil target")
		log.WithFields(log.Fields{"error": err, "key": key}).Error()
		return false, nil, err
	}

	var dec common.MigrateDecryptUnmarshaller

	err := dec.Unmarshal(data, obj)
	if err == nil {
		// it reaches here because dec.Unmarshal() return nil error & any of following conditions:
		// 1. there is no sensitive field in 'obj'. No re-encryption required.
		// 2. there is any sensitive field encrypted by the fixed default key in 'obj' that 'obj' need to be re-encrypted by DEK
		// 3. all sensitive fields are encrypted with a DEK and can be DEK-decrypted in 'obj'.
		if dec.ReEncryptRequired { // condition #2
			// data re-encryption is required because of switching from the fixed default key to variant DEK
			// notice: when this function returns, the sensitive fields in 'obj' are encrypted by DEK
			var dataReEncrypted []byte
			var enc common.EncryptMarshaller
			if dataReEncrypted, err = enc.Marshal(obj); err == nil {
				if err := nvJsonUnmarshal(key, dataReEncrypted, obj); err != nil {
					log.WithFields(log.Fields{"error": err, "key": key}).Warn("failed to unmarshal re-encrypted object")
				} else {
					return true, dec.GetFailToDecryptFields(), nil
				}
			} else {
				log.WithFields(log.Fields{"error": err, "key": key}).Error("re-encrypt object failed")
			}
		}
	} else {
		log.WithFields(log.Fields{"error": err, "key": key}).Error("dec.Unmarshal")
	}
	err = nvJsonUnmarshal(key, data, obj)

	return false, dec.GetFailToDecryptFields(), err
}

func getAllSubKeys(scope, store string) utils.Set {
	groups := utils.NewSet()

	var getLocal, getFed bool
	switch scope {
	case share.ScopeLocal:
		getLocal = true
	case share.ScopeFed:
		getFed = true
	}
	keys, err := cluster.GetStoreKeys(store)
	if err != nil {
		log.WithError(err).Warn("Failed to get store keys for file monitor groups")
	}
	for _, key := range keys {
		name := share.CLUSFileMonitorKey2Group(key)
		if strings.HasPrefix(name, api.FederalGroupPrefix) {
			if getFed {
				groups.Add(name)
			}
		} else if getLocal {
			groups.Add(name)
		}
	}

	return groups
}

var enc common.EncryptMarshaller
var dec common.DecryptUnmarshaller

// AcquireLock acquires a distributed lock. This is a simplified version: the caller
// cannot stop the wait early and will not be notified if the lock is lost.
// Pass a LockOptions to override consul session defaults (e.g. SessionTTL).
func (m clusterHelper) AcquireLock(key string, wait time.Duration, opts ...cluster.LockOptions) (cluster.LockInterface, error) {
	var lock cluster.LockInterface
	var err error

	// Only one argument is supported.
	if len(opts) > 0 {
		lock, err = cluster.NewLock(key, wait, opts[0])
	} else {
		lock, err = cluster.NewLock(key, wait)
	}
	if err != nil {
		log.WithFields(log.Fields{"error": err, "key": key}).Error("Create lock error")
		return nil, err
	} else if lock == nil {
		err = fmt.Errorf("Failed to create lock")
		log.WithFields(log.Fields{"error": err, "key": key}).Error("Create lock error")
		return nil, err
	}

	lKey := share.CLUSCtrlDistLockKey(key)
	stopCh := make(<-chan struct{})
	lostCh, err := lock.Lock(stopCh)
	if err != nil {
		log.WithFields(log.Fields{"error": err, "key": key}).Error("Acquire lock error")
		return nil, err
	} else if lostCh == nil {
		err = fmt.Errorf("Unable to acquire lock after %v", wait)
		msg := fmt.Sprintf("Acquire lock error: %s", err.Error())
		if value, err := cluster.Get(lKey); err == nil && value != nil {
			// Print locked-by info
			var locker share.CLUSDistLocker
			caller := utils.GetCaller(2, []string{"AcquireLock", "lockClusKey"})
			if nvJsonUnmarshal(lKey, value, &locker) != nil {
				log.WithFields(log.Fields{
					"key":    key,
					"caller": caller,
				}).Error(msg)
			} else {
				log.WithFields(log.Fields{
					"key":         key,
					"caller":      caller,
					"locked-by":   container.ShortContainerId(locker.LockedBy),
					"lock-caller": locker.Caller,
					"locked-at":   api.RESTTimeString(locker.LockedAt),
				}).Error(msg)
			}
		} else {
			log.WithFields(log.Fields{"key": key}).Error(msg)
		}
		return nil, err
	}

	// Write locked-by info
	// 0: callers(), 1: GetCaller(), 2: AcquireLock(), 3: lockClusKey()
	fn := utils.GetCaller(2, []string{"AcquireLock", "lockClusKey"})
	locker := &share.CLUSDistLocker{LockedBy: m.id, Caller: fn, LockedAt: time.Now()}
	value, err := json.Marshal(locker)
	if err != nil {
		// Suppress error: storing lock holder info is best-effort debug metadata
		log.WithError(err).Debug("Failed to marshal lock holder info")
	}
	if err := cluster.Put(lKey, value); err != nil {
		// Suppress error: storing lock holder info is best-effort debug metadata
		log.WithError(err).Debug("Failed to store lock holder info")
	}

	return lock, nil
}

func (m clusterHelper) ReleaseLock(lock cluster.LockInterface) {
	// Delete locked-by key
	if err := cluster.Delete(share.CLUSCtrlDistLockKey(lock.Key())); err != nil {
		log.WithError(err).Warn("Failed to delete lock holder key")
	}
	err := lock.Unlock()
	if err != nil {
		log.WithFields(log.Fields{"error": err, "key": lock.Key()}).Error()
	}
}

func translateErr(err error) error {
	if errors.Is(err, cluster.ErrKeyNotFound) || errors.Is(err, cluster.ErrEmptyStore) {
		return common.ErrObjectNotFound
	}
	return err
}

func (m clusterHelper) get(key string) ([]byte, uint64, error) {
	value, rev, err := cluster.GetRev(key)
	if err != nil || value == nil {
		return nil, rev, translateErr(err)
	} else {
		var wrt bool
		if value, err, wrt = UpgradeAndConvert(key, value); wrt {
			// wrt being true means value is out-of-date & it needs to get from kv again
			value, rev, err = cluster.GetRev(key)
			// [31, 139] is the first 2 bytes of gzip-format data
			if needToUnzip(key, value) {
				value = utils.GunzipBytes(value)
				if value == nil {
					err = fmt.Errorf("Failed to unzip data")
				}
			}
		}
		return value, rev, err
	}
}

func (m clusterHelper) putSizeAware(txn *cluster.ClusterTransact, key string, value []byte, quiet bool) error {
	if len(value) >= cluster.KVValueSizeMax { // 512 * 1024
		zb := utils.GzipBytes(value)
		if len(zb) >= cluster.KVValueSizeMax { // 512 * 1024
			err := fmt.Errorf("zip data(%d) too big", len(zb))
			log.WithFields(log.Fields{"key": key}).Error(err)
			return err
		}
		if txn != nil {
			if quiet {
				txn.PutQuiet(key, zb)
			} else {
				txn.PutBinary(key, zb)
			}
			return nil
		} else {
			if quiet {
				return cluster.PutQuiet(key, zb)
			} else {
				return cluster.PutBinary(key, zb)
			}
		}
	} else {
		if txn != nil {
			if quiet {
				txn.PutQuiet(key, value)
			} else {
				txn.Put(key, value)
			}
			return nil
		} else {
			if quiet {
				return cluster.PutQuiet(key, value)
			} else {
				return cluster.Put(key, value)
			}
		}
	}
}

/*
	func (m clusterHelper) putSizeAwareRev(key string, value []byte, rev uint64) error {
		if len(value) >= cluster.KVValueSizeMax { // 512 * 1024
			zb := utils.GzipBytes(value)
			if len(zb) >= cluster.KVValueSizeMax { // 512 * 1024
				err := fmt.Errorf("zip data(%d) too big", len(zb))
				log.WithFields(log.Fields{"key": key}).Error(err)
				return err
			}
			return cluster.PutBinaryRev(key, zb, rev)
		} else {
			return cluster.PutRev(key, value, rev)
		}
	}

// do not consider UpgradeAndConvert yet. if need to do UpgradeAndConvert, value size needs to be considered in UpgradeAndConvert()

	func (m clusterHelper) getGzipAware(key string) ([]byte, uint64, error) {
		value, rev, err := cluster.GetRev(key)
		if err != nil || value == nil {
			return nil, rev, err
		} else {
			// [31, 139] is the first 2 bytes of gzip-format data
			if len(value) >= 2 && value[0] == 31 && value[1] == 139 {
				value = utils.GunzipBytes(value)
				if value == nil {
					err = fmt.Errorf("Failed to unzip data")
				}
			}
			return value, rev, err
		}
	}
*/

// This function tries to get installation ID from consul in a concurrency safe way.
//  1. Try to get installation ID.
//     a. If it exists, someone has set it up.  Just return the ID.
//     b. If not, we have to create one.
//  2. Generate installation and save it to consul using PutRev.
//  3. If we receive CASError, that means conflict happens.  Retry so we get the consistent result.
//
// TODO: We can wrap those code, so certmanager.checkAndRotateCert() and this function can share most of codes.
func (m clusterHelper) GetOrCreateInstallationID() (string, error) {
	var id string
	if err := RetryOnCASError(DefaultRetryNumber, func() error {
		var index uint64
		var value []byte
		var err error

		key := share.CLUSCtrlInstallationKey
		value, index, err = m.get(key)
		if err != nil && !errors.Is(err, common.ErrObjectNotFound) {
			return err
		}
		id = string(value)
		if id != "" {
			// Already have an installation ID stored in "id". Do nothing
			return nil
		}

		// Now installation id is either absent or invalid.  We need to generate a new ID.

		id, err = utils.GetGuid()
		if err != nil {
			return err
		}

		value, err = cluster.Get(share.CLUSNextKeyRotationTSKey)
		if err != nil && !errors.Is(err, cluster.ErrKeyNotFound) {
			log.WithError(err).Warn("Failed to get key rotation timestamp")
		}
		if len(value) == 0 {
			if err = SetNextKeyRotationTime(m.keyRotationDuration); err != nil {
				log.WithError(err).Warn("Failed to set next key rotation time")
			}
		}

		if err = cluster.PutRev(key, []byte(id), index); err != nil {
			// Return the error. CASError will be automatically retried.
			return err
		}

		return nil
	}); err != nil {
		return "", err
	}

	return id, nil
}

// Installation ID will be cached for the given TTL.
// This is to correct data inconsistency that could happen during fresh install.
func (m *clusterHelper) GetInstallationID() (string, error) {
	// Get from cache if it exists and does not expire.
	installationIDLock.RLock()
	if installationID != "" && time.Now().Before(installationIDLastUpdate.Add(InstallationCacheTTL)) {
		installationIDLock.RUnlock()
		return installationID, nil
	}
	installationIDLock.RUnlock()

	installationIDLock.Lock()
	defer installationIDLock.Unlock()

	// Otherwise try to get/create one.
	id, err := m.GetOrCreateInstallationID()
	if err != nil {
		return "", err
	}
	if installationID != id {
		log.WithFields(log.Fields{"id": id}).Info("installation ID is updated")
		installationID = id
	}
	installationIDLastUpdate = time.Now()
	return id, err
}

func (m clusterHelper) GetAllEnforcers() []*share.CLUSAgent {
	store := share.CLUSAgentStore
	keys, err := cluster.GetStoreKeys(store)
	if err != nil {
		log.WithError(err).Warn("Failed to get enforcer store keys")
	}
	all := make([]*share.CLUSAgent, 0)
	for _, key := range keys {
		if value, err := cluster.Get(key); err == nil {
			var agent share.CLUSAgent
			if err := nvJsonUnmarshal(key, value, &agent); err != nil {
				log.WithError(err).Warn("Failed to unmarshal enforcer agent")
				continue
			}
			all = append(all, &agent)
		} else {
			log.WithFields(log.Fields{"error": err}).Debug()
		}
	}
	return all
}

func (m clusterHelper) GetAllControllers() ([]*share.CLUSController, error) {
	store := share.CLUSControllerStore
	keys, err := cluster.GetStoreKeys(store)
	all := make([]*share.CLUSController, 0)
	if err != nil {
		log.WithFields(log.Fields{"err": err}).Error()
		return all, translateErr(err)
	}
	for _, key := range keys {
		if value, err := cluster.Get(key); err == nil {
			var ctrl share.CLUSController
			if err := nvJsonUnmarshal(key, value, &ctrl); err != nil {
				log.WithError(err).Warn("Failed to unmarshal controller")
				continue
			}
			all = append(all, &ctrl)
		} else {
			log.WithFields(log.Fields{"error": err}).Debug()
		}
	}
	return all, nil
}

func (m clusterHelper) SetCtrlState(key string) error {
	return cluster.Put(key, []byte(share.CLUSCtrlEnabledValue))
}

func (m clusterHelper) UnsetCtrlState(key string) {
	if err := cluster.Delete(key); err != nil {
		log.WithError(err).Warn("Failed to unset controller state")
	}
}

func (m clusterHelper) GetCtrlState(key string) bool {
	value, _, err := m.get(key)
	if err != nil {
		// Log error: this is polled frequently; use Debug to avoid flooding
		log.WithError(err).Debug("Failed to get controller state")
	}
	return value != nil
}

func (m clusterHelper) GetSystemConfigRev(acc *access.AccessControl) (*share.CLUSSystemConfig, uint64) {
	var conf share.CLUSSystemConfig

	key := share.CLUSConfigSystemKey
	value, rev, err := m.get(key)
	if err != nil && !errors.Is(err, common.ErrObjectNotFound) {
		log.WithError(err).Warn("Failed to get system config")
	}
	if value != nil {
		if err := nvJsonUnmarshal(key, value, &conf); err != nil {
			log.WithError(err).Warn("failed to unmarshal system config")
			return nil, 0
		}

		if !acc.Authorize(&conf, nil) {
			return nil, 0
		}

		return &conf, rev
	} else {
		// Cannot return &common.DefaultSystemConfig, the caller will change the content
		conf = common.DefaultSystemConfig

		if !acc.Authorize(&conf, nil) {
			return nil, 0
		}

		return &conf, 0
	}
}

func (m clusterHelper) PutSystemConfigRev(conf *share.CLUSSystemConfig, rev uint64) error {
	key := share.CLUSConfigSystemKey
	value, err := enc.Marshal(conf)
	if err != nil {
		return fmt.Errorf("failed to marshal system config: %w", err)
	}
	if err = cluster.PutRev(key, value, rev); err == nil {
		return cluster.Put(share.NetworkSystemKey, value)
	}
	return err
}

func (m clusterHelper) GetScanConfigRev(acc *access.AccessControl) (*share.CLUSScanConfig, uint64) {
	var conf share.CLUSScanConfig

	key := share.CLUSConfigScanKey
	value, rev, err := m.get(key)
	if err != nil && !errors.Is(err, common.ErrObjectNotFound) {
		log.WithError(err).Warn("Failed to get scan config")
	}
	if value != nil {
		if err := nvJsonUnmarshal(key, value, &conf); err != nil {
			log.WithError(err).Warn("failed to unmarshal scan config")
			return nil, 0
		}

		if !acc.Authorize(&conf, nil) {
			return nil, 0
		}

		return &conf, rev
	} else {
		if !acc.Authorize(&conf, nil) {
			return nil, 0
		}

		return &conf, 0
	}
}

func (m clusterHelper) GetFedSystemConfigRev(acc *access.AccessControl) (*share.CLUSSystemConfig, uint64) {
	var conf share.CLUSSystemConfig

	if !acc.Authorize(&conf, nil) {
		return nil, 0
	}

	key := share.CLUSFedKey(share.CFGEndpointSystem)
	value, rev, err := m.get(key)
	if err != nil && !errors.Is(err, common.ErrObjectNotFound) {
		log.WithError(err).Warn("Failed to get fed system config")
	}
	if value != nil {
		if err := nvJsonUnmarshal(key, value, &conf); err != nil {
			log.WithError(err).Warn("failed to unmarshal fed system config")
			return nil, 0
		}
		return &conf, rev
	} else {
		return &conf, 0
	}
}

func (m clusterHelper) PutFedSystemConfigRev(conf *share.CLUSSystemConfig, rev uint64) error {
	key := share.CLUSFedKey(share.CFGEndpointSystem)
	conf.CfgType = share.FederalCfg
	value, err := enc.Marshal(conf)
	if err != nil {
		return fmt.Errorf("failed to marshal fed system config: %w", err)
	}
	if rev == 0 {
		return cluster.Put(key, value)
	} else {
		return cluster.PutRev(key, value, rev)
	}
}

func (m clusterHelper) GetDomain(name string, acc *access.AccessControl) (*share.CLUSDomain, uint64, error) {
	key := share.CLUSDomainKey(name)
	value, rev, err := m.get(key)
	if err != nil && !errors.Is(err, common.ErrObjectNotFound) {
		log.WithError(err).Warn("Failed to get domain")
	}
	if value != nil {
		var domain share.CLUSDomain
		if err := nvJsonUnmarshal(key, value, &domain); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}

		if !acc.Authorize(&domain, nil) {
			return nil, 0, common.ErrObjectAccessDenied
		}

		return &domain, rev, nil
	}
	return nil, 0, common.ErrObjectNotFound
}

func (m clusterHelper) PutDomainIfNotExist(domain *share.CLUSDomain) error {
	key := share.CLUSDomainKey(domain.Name)
	value, err := json.Marshal(domain)
	if err != nil {
		return fmt.Errorf("failed to marshal domain: %w", err)
	}
	return cluster.PutIfNotExist(key, value, true)
}

func (m clusterHelper) PutDomain(domain *share.CLUSDomain, rev *uint64) error {
	key := share.CLUSDomainKey(domain.Name)
	value, err := json.Marshal(domain)
	if err != nil {
		return fmt.Errorf("failed to marshal domain: %w", err)
	}
	if rev == nil {
		return cluster.Put(key, value)
	} else {
		return cluster.PutRev(key, value, *rev)
	}
}

func (m clusterHelper) DeleteDomain(name string) error {
	key := share.CLUSDomainKey(name)
	return cluster.Delete(key)
}

func (m clusterHelper) GetAllLearnedGroups(acc *access.AccessControl) map[string]*share.CLUSGroup {
	groups := make(map[string]*share.CLUSGroup)

	store := share.CLUSConfigGroupStore
	keys, err := cluster.GetStoreKeys(store)
	if err != nil {
		log.WithError(err).Warn("Failed to get learned group store keys")
	}
	for _, key := range keys {
		value, _, err := m.get(key)
		if err != nil {
			log.WithError(err).Warn("Failed to get group")
		}
		if value != nil {
			var group share.CLUSGroup
			if err := nvJsonUnmarshal(key, value, &group); err != nil {
				log.WithError(err).Warn("failed to unmarshal cluster value")
			}
			if !acc.Authorize(&group, nil) {
				continue
			}

			if group.CfgType == share.Learned {
				groups[group.Name] = &group
			}
		}
	}

	return groups
}

// notice: for "fed" scope, groups of "external"/"nodes"/"containers" are also returned
func (m clusterHelper) GetAllGroups(scope string, acc *access.AccessControl) map[string]*share.CLUSGroup {
	groups := make(map[string]*share.CLUSGroup)

	var getLocal, getFed bool
	switch scope {
	case share.ScopeLocal:
		getLocal = true
	case share.ScopeFed:
		getFed = true
	}
	store := share.CLUSConfigGroupStore
	keys, err := cluster.GetStoreKeys(store)
	if err != nil {
		log.WithError(err).Warn("Failed to get group store keys")
	}
	for _, key := range keys {
		gprName := share.CLUSGroupKey2Name(key)
		if (getFed && strings.HasPrefix(gprName, api.FederalGroupPrefix)) || (getLocal && !strings.HasPrefix(gprName, api.FederalGroupPrefix)) {
			value, _, err := m.get(key)
			if err != nil {
				log.WithError(err).Warn("Failed to get group from cluster")
			}
			if value != nil {
				var group share.CLUSGroup
				if err := nvJsonUnmarshal(key, value, &group); err != nil {
					log.WithError(err).Warn("failed to unmarshal cluster value")
				}

				if !acc.Authorize(&group, nil) {
					continue
				}

				if (group.CfgType == share.FederalCfg && getFed) || (group.CfgType != share.FederalCfg && getLocal) ||
					group.Name == api.LearnedExternal {
					groups[group.Name] = &group
				}
			}
		}
	}

	return groups
}

func (m clusterHelper) GetAllGroupNames(scope string) utils.Set {
	return getAllSubKeys(scope, share.CLUSConfigGroupStore)
}

func (m clusterHelper) GetGroup(name string, acc *access.AccessControl) (*share.CLUSGroup, uint64, error) {
	var group share.CLUSGroup

	key := share.CLUSGroupKey(name)
	value, rev, err := m.get(key)
	if err != nil {
		return nil, 0, err
	}
	if value != nil {
		if err := nvJsonUnmarshal(key, value, &group); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		if !acc.Authorize(&group, nil) {
			return nil, 0, common.ErrObjectAccessDenied
		}
		return &group, rev, nil
	}
	return nil, 0, common.ErrObjectNotFound
}

func (m clusterHelper) PutGroup(group *share.CLUSGroup, create bool) error {
	key := share.CLUSGroupKey(group.Name)
	if group.ProfileMode == "" {
		group.ProfileMode = group.PolicyMode
	}

	value, err := json.Marshal(group)
	if err != nil {
		return err
	}
	if create {
		if err := cluster.PutIfNotExist(key, value, false); err != nil {
			return err
		}
		return m.DuplicateNetworkKeyIfNotExist(key, value)
	}

	if err := m.DuplicateNetworkKey(key, value); err != nil {
		return err
	}
	return cluster.Put(key, value)
}

func (m clusterHelper) PutGroupRev(group *share.CLUSGroup, rev uint64) error {
	key := share.CLUSGroupKey(group.Name)
	if group.ProfileMode == "" {
		group.ProfileMode = group.PolicyMode
	}

	value, err := json.Marshal(group)
	if err != nil {
		return fmt.Errorf("failed to marshal group: %w", err)
	}
	if err := cluster.PutRev(key, value, rev); err != nil {
		return err
	}

	return m.DuplicateNetworkKeyIfNotExist(key, value)
}

func (m clusterHelper) PutGroupTxn(txn *cluster.ClusterTransact, group *share.CLUSGroup) error {
	key := share.CLUSGroupKey(group.Name)
	if group.ProfileMode == "" {
		group.ProfileMode = group.PolicyMode
	}
	value, err := json.Marshal(group)
	if err != nil {
		return err
	}
	txn.Put(key, value)
	if err := m.DuplicateNetworkKeyTxn(txn, key, value); err != nil {
		return err
	}
	return nil
}

func (m clusterHelper) DeleteGroup(name string) error {
	if err := cluster.Delete(share.CLUSGroupKey(name)); err != nil {
		log.WithError(err).Warn("Failed to delete group key")
	}
	return cluster.Delete(share.CLUSGroupNetworkKey(name))
}

func (m clusterHelper) DeleteGroupTxn(txn *cluster.ClusterTransact, name string) {
	txn.Delete(share.CLUSGroupKey(name))
	txn.Delete(share.CLUSGroupNetworkKey(name))
}

// -- Policy

func (m clusterHelper) GetPolicyRuleList() []*share.CLUSRuleHead {
	crhs := make([]*share.CLUSRuleHead, 0)
	//since 3.2.1 rulelist key is changed to
	//CLUSPolicyZipRuleListKey from CLUSPolicyRuleListKey
	key := share.CLUSPolicyZipRuleListKey(share.DefaultPolicyName)
	value, _, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("Failed to get policy rule list from cluster")
	}
	if value != nil {
		if err := nvJsonUnmarshal(key, value, &crhs); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return crhs
	}

	return crhs
}

func (m clusterHelper) PutPolicyRuleList(crhs []*share.CLUSRuleHead) error {
	//since 3.2.1 rulelist key is changed to
	//CLUSPolicyZipRuleListKey from CLUSPolicyRuleListKey
	key := share.CLUSPolicyZipRuleListKey(share.DefaultPolicyName)
	value, err := json.Marshal(crhs)
	if err != nil {
		return err
	}
	zb := utils.GzipBytes(value)
	return cluster.PutBinary(key, zb)
}

func (m clusterHelper) PutPolicyRuleListTxn(txn *cluster.ClusterTransact, crhs []*share.CLUSRuleHead) error {
	// 	err := m.PutPolicyRuleList(crhs)
	// 	if err != nil {
	// 		log.WithFields(log.Fields{"error": err}).Error("Failed to write to cluster")
	// 	}
	// 	return err

	// transaction has 64-entry limitation ! multiple transactions are triggered in txn.Apply() if > 64 entries
	//since 3.2.1 rulelist key is changed to
	//CLUSPolicyZipRuleListKey from CLUSPolicyRuleListKey
	key := share.CLUSPolicyZipRuleListKey(share.DefaultPolicyName)
	value, err := json.Marshal(crhs)
	if err != nil {
		return err
	}
	zb := utils.GzipBytes(value)
	txn.PutBinary(key, zb)
	return nil
}

func (m clusterHelper) PutPolicyRuleListZip(key string, array []byte) error {
	zb := utils.GzipBytes(array)
	return cluster.PutBinary(key, zb)
}

func (m clusterHelper) GetPolicyRule(id uint32) (*share.CLUSPolicyRule, uint64) {
	key := share.CLUSPolicyRuleKey(share.DefaultPolicyName, id)
	value, rev, err := m.get(key)
	if err != nil && !errors.Is(err, common.ErrObjectNotFound) {
		log.WithError(err).Warn("failed to get policy rule")
	}
	if value != nil {
		var rule share.CLUSPolicyRule
		if err := nvJsonUnmarshal(key, value, &rule); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return &rule, rev
	}

	return nil, 0
}

func (m clusterHelper) PutPolicyRule(rule *share.CLUSPolicyRule) error {
	key := share.CLUSPolicyRuleKey(share.DefaultPolicyName, rule.ID)
	value, err := json.Marshal(rule)
	if err != nil {
		return err
	}
	return cluster.Put(key, value)
}

func (m clusterHelper) PutPolicyRuleTxn(txn *cluster.ClusterTransact, rule *share.CLUSPolicyRule) error {
	// 	err := m.PutPolicyRule(rule)
	// 	if err != nil {
	// 		log.WithFields(log.Fields{"error": err}).Error("Failed to write to cluster")
	// 	}
	// 	return err

	// transaction has 64-entry limitation ! multiple transactions are triggered in txn.Apply() if > 64 entries
	key := share.CLUSPolicyRuleKey(share.DefaultPolicyName, rule.ID)
	value, err := json.Marshal(rule)
	if err != nil {
		return err
	}
	txn.Put(key, value)
	return nil
}

func (m clusterHelper) PutPolicyRuleRev(rule *share.CLUSPolicyRule, rev uint64) error {
	key := share.CLUSPolicyRuleKey(share.DefaultPolicyName, rule.ID)
	value, err := json.Marshal(rule)
	if err != nil {
		return err
	}
	return cluster.PutRev(key, value, rev)
}

func (m clusterHelper) DeletePolicyRule(id uint32) error {
	key := share.CLUSPolicyRuleKey(share.DefaultPolicyName, id)
	return cluster.Delete(key)
}

func (m clusterHelper) DeletePolicyRuleTxn(txn *cluster.ClusterTransact, id uint32) error {
	// transaction has 64-entry limitation ! multiple transactions are triggered in txn.Apply() if > 64 entries
	key := share.CLUSPolicyRuleKey(share.DefaultPolicyName, id)
	txn.Delete(key)
	return nil
}

func (m clusterHelper) PutPolicyVer(s *share.CLUSGroupIPPolicyVer) error {
	key := share.CLUSPolicyIPRulesKey(s.Key)
	value, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("failed to marshal policy ver: %w", err)
	}
	return cluster.Put(key, value)
}

func (m clusterHelper) PutPolicyVerNode(s *share.CLUSGroupIPPolicyVer) error {
	key := share.CLUSPolicyIPRulesKeyNode(s.Key, s.NodeId)
	value, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("failed to marshal policy ver node: %w", err)
	}
	return cluster.Put(key, value)
}

func (m clusterHelper) PutDlpVer(s *share.CLUSDlpRuleVer) error {
	key := share.CLUSDlpWorkloadRulesKey(s.Key)
	value, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("failed to marshal dlp ver: %w", err)
	}
	return cluster.Put(key, value)
}

// event policy

func (m clusterHelper) GetResponseRuleList(policyName string) []*share.CLUSRuleHead {
	crhs := make([]*share.CLUSRuleHead, 0)
	key := share.CLUSResponseRuleListKey(policyName)
	value, _, err := m.get(key)
	if err != nil && !errors.Is(err, common.ErrObjectNotFound) {
		log.WithError(err).Warn("failed to get response rule list")
	}
	if value != nil {
		if err := nvJsonUnmarshal(key, value, &crhs); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return crhs
	}

	return crhs
}

func (m clusterHelper) GetResponseRule(policyName string, id uint32) (*share.CLUSResponseRule, uint64) {
	key := share.CLUSResponseRuleKey(policyName, id)
	value, rev, err := m.get(key)
	if err != nil && !errors.Is(err, common.ErrObjectNotFound) {
		log.WithError(err).Warn("failed to get response rule")
	}
	if value != nil {
		var rule share.CLUSResponseRule
		if err := nvJsonUnmarshal(key, value, &rule); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return &rule, rev
	}

	return nil, 0
}

func (m clusterHelper) PutResponseRuleList(policyName string, crhs []*share.CLUSRuleHead) error {
	key := share.CLUSResponseRuleListKey(policyName)
	value, err := json.Marshal(crhs)
	if err != nil {
		return err
	}
	return cluster.Put(key, value)
}

func (m clusterHelper) PutResponseRuleListTxn(policyName string, txn *cluster.ClusterTransact, crhs []*share.CLUSRuleHead) error {
	key := share.CLUSResponseRuleListKey(policyName)
	value, err := json.Marshal(crhs)
	if err != nil {
		return err
	}
	txn.Put(key, value)
	return nil
}

func (m clusterHelper) PutResponseRuleRev(policyName string, rule *share.CLUSResponseRule, rev uint64) error {
	key := share.CLUSResponseRuleKey(policyName, rule.ID)
	value, err := json.Marshal(rule)
	if err != nil {
		return err
	}
	return cluster.PutRev(key, value, rev)
}

func (m clusterHelper) PutResponseRule(policyName string, rule *share.CLUSResponseRule) error {
	key := share.CLUSResponseRuleKey(policyName, rule.ID)
	value, err := json.Marshal(rule)
	if err != nil {
		return err
	}
	return cluster.Put(key, value)
}

func (m clusterHelper) PutResponseRuleTxn(policyName string, txn *cluster.ClusterTransact, rule *share.CLUSResponseRule) error {
	key := share.CLUSResponseRuleKey(policyName, rule.ID)
	value, err := json.Marshal(rule)
	if err != nil {
		return err
	}
	txn.Put(key, value)
	return nil
}

func (m clusterHelper) DeleteResponseRule(policyName string, id uint32) error {
	key := share.CLUSResponseRuleKey(policyName, id)
	return cluster.Delete(key)
}

func (m clusterHelper) DeleteResponseRuleTxn(policyName string, txn *cluster.ClusterTransact, id uint32) {
	key := share.CLUSResponseRuleKey(policyName, id)
	txn.Delete(key)
}

// Server

func (m clusterHelper) GetAllServers(acc *access.AccessControl) map[string]*share.CLUSServer {
	servers := make(map[string]*share.CLUSServer)

	keys, err := cluster.GetStoreKeys(share.CLUSConfigServerStore)
	if err != nil {
		log.WithError(err).Debug("Failed to get server store keys")
	}
	for _, key := range keys {
		value, _, err := m.get(key)
		if err != nil {
			log.WithError(err).Warn("Failed to get server from cluster")
		}
		if value != nil {
			var cs share.CLUSServer
			if err := nvJsonUnmarshal(key, value, &cs); err != nil {
				log.WithError(err).Warn("failed to unmarshal cluster value")
			}

			if !acc.Authorize(&cs, nil) {
				continue
			}

			servers[cs.Name] = &cs
		}
	}

	return servers
}

func (m clusterHelper) GetServerRev(name string, acc *access.AccessControl) (*share.CLUSServer, uint64, error) {
	key := share.CLUSServerKey(name)
	value, rev, err := m.get(key)
	if err != nil && !errors.Is(err, common.ErrObjectNotFound) {
		log.WithError(err).Warn("Failed to get server rev from cluster")
	}
	if value != nil {
		var server share.CLUSServer
		if err := nvJsonUnmarshal(key, value, &server); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}

		if !acc.Authorize(&server, nil) {
			return nil, 0, common.ErrObjectAccessDenied
		}

		return &server, rev, nil
	}
	return nil, 0, common.ErrObjectNotFound
}

func (m clusterHelper) PutServerRev(server *share.CLUSServer, rev uint64) error {
	key := share.CLUSServerKey(server.Name)
	value, err := enc.Marshal(server)
	if err != nil {
		return fmt.Errorf("failed to marshal server: %w", err)
	}
	return cluster.PutRev(key, value, rev)
}

func (m clusterHelper) PutServerIfNotExist(server *share.CLUSServer) error {
	key := share.CLUSServerKey(server.Name)
	value, err := enc.Marshal(server)
	if err != nil {
		return fmt.Errorf("failed to marshal server: %w", err)
	}
	return cluster.PutIfNotExist(key, value, true)
}

func (m clusterHelper) DeleteServer(name string) error {
	key := share.CLUSServerKey(name)
	return cluster.Delete(key)
}

// User/User role

func (m clusterHelper) GetAllUsers(acc *access.AccessControl) map[string]*share.CLUSUser {
	users := make(map[string]*share.CLUSUser)

	keys, err := cluster.GetStoreKeys(share.CLUSConfigUserStore)
	if err != nil {
		log.WithError(err).Warn("Failed to get user store keys")
	}
	for _, key := range keys {
		value, _, err := m.get(key)
		if err != nil {
			log.WithError(err).Warn("Failed to get user from cluster")
		}
		if value != nil {
			var user share.CLUSUser
			if err := nvJsonUnmarshal(key, value, &user); err != nil {
				log.WithError(err).Warn("failed to unmarshal cluster value")
			}

			if !acc.Authorize(&user, nil) {
				continue
			}
			users[user.Fullname] = &user
		}
	}

	return users
}

// caller needs to decide whether to authorize accessing each returned user object
func (m clusterHelper) GetAllUsersNoAuth() map[string]*share.CLUSUser {
	users := make(map[string]*share.CLUSUser)

	keys, err := cluster.GetStoreKeys(share.CLUSConfigUserStore)
	if err != nil {
		log.WithError(err).Warn("Failed to get user store keys")
	}
	for _, key := range keys {
		value, _, err := m.get(key)
		if err != nil {
			log.WithError(err).Warn("failed to get user key")
		}
		if value != nil {
			var user share.CLUSUser
			if err := nvJsonUnmarshal(key, value, &user); err != nil {
				log.WithError(err).Warn("failed to unmarshal cluster value")
			}
			users[user.Fullname] = &user
		}
	}

	return users
}

func (m clusterHelper) GetUserRev(fullname string, acc *access.AccessControl) (*share.CLUSUser, uint64, error) {
	key := share.CLUSUserKey(url.QueryEscape(fullname))
	value, rev, err := m.get(key)
	if err != nil && !errors.Is(err, common.ErrObjectNotFound) {
		log.WithError(err).Warn("failed to get user rev")
	}
	if value != nil {
		var user share.CLUSUser
		if err := nvJsonUnmarshal(key, value, &user); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}

		if !acc.Authorize(&user, nil) {
			return nil, 0, common.ErrObjectAccessDenied
		}

		return &user, rev, nil
	}
	return nil, 0, common.ErrObjectNotFound
}

func (m clusterHelper) PutUserRev(user *share.CLUSUser, rev uint64) error {
	key := share.CLUSUserKey(url.QueryEscape(user.Fullname))
	value, err := json.Marshal(user)
	if err != nil {
		return err
	}
	return cluster.PutRev(key, value, rev)
}

func (m clusterHelper) PutUser(user *share.CLUSUser) error {
	key := share.CLUSUserKey(url.QueryEscape(user.Fullname))
	value, err := json.Marshal(user)
	if err != nil {
		return err
	}
	return cluster.Put(key, value)
}

func (m clusterHelper) CreateUser(user *share.CLUSUser) error {
	key := share.CLUSUserKey(url.QueryEscape(user.Fullname))
	value, err := json.Marshal(user)
	if err != nil {
		return err
	}
	// User password is already hashed
	return cluster.PutIfNotExist(key, value, false)
}

func (m clusterHelper) DeleteUser(fullname string) error {
	key := share.CLUSUserKey(url.QueryEscape(fullname))
	return cluster.Delete(key)
}

func (m clusterHelper) GetProcessProfile(group string) *share.CLUSProcessProfile {
	key := share.CLUSProfileConfigKey(group)
	value, _, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get process profile")
	}
	if value != nil {
		var pp share.CLUSProcessProfile
		if err := nvJsonUnmarshal(key, value, &pp); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return &pp
	}
	return nil
}

func (m clusterHelper) PutProcessProfile(group string, pg *share.CLUSProcessProfile) error {
	// nodes [default policy mode]: "Discover"
	if group == api.AllHostGroup && pg.Mode == "" {
		pg.Mode = share.PolicyModeLearn
	}

	key := share.CLUSProfileConfigKey(group)
	value, err := json.Marshal(pg)
	if err != nil {
		return err
	}
	// To suppress extensive logging
	log.WithFields(log.Fields{"key": key, "group": pg.Group, "mode": pg.Mode, "process": len(pg.Process)}).Debug()
	if err := m.DuplicateNetworkKey(key, value); err != nil {
		return err
	}
	return m.putSizeAware(nil, key, value, true)
}

func (m clusterHelper) PutProcessProfileTxn(txn *cluster.ClusterTransact, group string, pg *share.CLUSProcessProfile) error {
	// nodes [default policy mode]: "Discover"
	if group == api.AllHostGroup && pg.Mode == "" {
		pg.Mode = share.PolicyModeLearn
	}

	key := share.CLUSProfileConfigKey(group)
	value, err := json.Marshal(pg)
	if err != nil {
		return err
	}
	log.WithFields(log.Fields{"key": key, "group": pg.Group, "mode": pg.Mode, "process": len(pg.Process)}).Debug()
	if err := m.putSizeAware(txn, key, value, true); err == nil {
		return m.DuplicateNetworkKeyTxn(txn, key, value)
	} else {
		return err
	}
}

func (m clusterHelper) PutProcessProfileIfNotExist(group string, pg *share.CLUSProcessProfile) error {
	key := share.CLUSProfileConfigKey(group)
	value, err := json.Marshal(pg)
	if err != nil {
		return err
	}

	log.WithFields(log.Fields{"key": key, "group": pg.Group, "process": len(pg.Process)}).Debug("GRP: ")
	if err := m.DuplicateNetworkKeyIfNotExist(key, value); err != nil {
		return err
	}
	if needToZip(key, value) {
		value = utils.GzipBytes(value)
	}
	return cluster.PutIfNotExist(key, value, true)
}

func (m clusterHelper) DeleteProcessProfileTxn(txn *cluster.ClusterTransact, group string) error {
	key1 := share.CLUSProfileConfigKey(group)
	key2 := share.CLUSProfileKey(group)
	if txn == nil {
		if err := cluster.Delete(key1); err != nil {
			log.WithError(err).Warn("Failed to delete process profile config key")
		}
		return cluster.Delete(key2)
	} else {
		txn.Delete(key1)
		txn.Delete(key2)
		return nil
	}
}

func (m clusterHelper) GetAllProcessProfileSubKeys(scope string) utils.Set {
	return getAllSubKeys(scope, share.CLUSConfigProcessProfileStore)
}

// Scanner
func (m clusterHelper) PutScannerTxn(txn *cluster.ClusterTransact, s *share.CLUSScanner) error {
	key := share.CLUSScannerKey(s.ID)
	value, err := json.Marshal(s)
	if err != nil {
		return err
	}
	txn.Put(key, value)
	return nil
}

func (m clusterHelper) GetAllScanner(acc *access.AccessControl) []*share.CLUSScanner {
	scanners := make([]*share.CLUSScanner, 0)
	if keys, err := cluster.GetStoreKeys(share.CLUSScannerStore); err == nil {
		for _, key := range keys {
			var s share.CLUSScanner
			value, _, err := m.get(key)
			if err != nil {
				log.WithError(err).Debug("failed to get scanner data")
			}
			if value != nil {
				if err := nvJsonUnmarshal(key, value, &s); err != nil {
					log.WithError(err).Warn("failed to unmarshal cluster value")
				}

				if acc.Authorize(&s, nil) && s.ID != share.CLUSScannerDBVersionID {
					scanners = append(scanners, &s)
				}
			}
		}
	}
	return scanners
}

func (m clusterHelper) GetScannerStats(id string) (*share.CLUSScannerStats, error) {
	var s share.CLUSScannerStats
	key := share.CLUSScannerStatsKey(id)
	value, _, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get scanner stats")
	}
	if value == nil {
		return nil, common.ErrObjectNotFound
	}

	if err := nvJsonUnmarshal(key, value, &s); err != nil {
		log.WithError(err).Warn("failed to unmarshal cluster value")
	}
	return &s, nil
}

func (m clusterHelper) CreateScannerStats(id string) error {
	// Create scanner stats if not exist
	var s share.CLUSScannerStats
	key := share.CLUSScannerStatsKey(id)
	value, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return cluster.PutRev(key, value, 0)
}

func (m clusterHelper) PutScannerStats(id string, objType share.ScanObjectType, result *share.ScanResult) error {
	// result can be nil
	var scanned bool
	if result != nil && (result.Error == share.ScanErrorCode_ScanErrNone || result.Error == share.ScanErrorCode_ScanErrNotSupport) {
		scanned = true
	}

	var s share.CLUSScannerStats
	key := share.CLUSScannerStatsKey(id)

	var err error
	var value []byte
	var rev uint64
	retry := 0
	for retry < 3 {
		value, rev, err = m.get(key)
		if err != nil {
			log.WithError(err).Warn("failed to get scanner stats")
		}
		if value == nil {
			return common.ErrObjectNotFound
		}

		if err := nvJsonUnmarshal(key, value, &s); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
			return err
		}

		switch objType {
		case share.ScanObjectType_IMAGE:
			s.TotalImages++
			if scanned {
				s.ScannedImages++
			}
		case share.ScanObjectType_CONTAINER:
			s.TotalContainers++
			if scanned {
				s.ScannedContainers++
			}
		case share.ScanObjectType_HOST:
			s.TotalHosts++
			if scanned {
				s.ScannedHosts++
			}
		case share.ScanObjectType_SERVERLESS:
			s.TotalServerless++
			if scanned {
				s.ScannedServerless++
			}
		}

		value, err = json.Marshal(s)
		if err != nil {
			return err
		}
		if err := cluster.PutRev(key, value, rev); err != nil {
			retry++
		} else {
			return nil
		}
	}

	return common.ErrAtomicWriteFail
}

func (m clusterHelper) GetScanner(id string, acc *access.AccessControl) (*share.CLUSScanner, error) {
	key := share.CLUSScannerKey(id)
	value, _, err := m.get(key)
	if err != nil {
		return nil, err
	}
	if value != nil {
		var s share.CLUSScanner
		if err := nvJsonUnmarshal(key, value, &s); err != nil {
			return nil, err
		}

		if !acc.Authorize(&s, nil) {
			return nil, common.ErrObjectAccessDenied
		}

		return &s, nil
	}
	return nil, common.ErrObjectNotFound
}

// GetScannerRev gets scanner with revision for internal operations (no auth check)
func (m clusterHelper) GetScannerRev(id string) (*share.CLUSScanner, uint64, error) {
	key := share.CLUSScannerKey(id)
	value, rev, err := m.get(key)
	if err != nil {
		return nil, 0, err
	}
	if value == nil {
		return nil, 0, common.ErrObjectNotFound
	}

	var s share.CLUSScanner
	if err := nvJsonUnmarshal(key, value, &s); err != nil {
		return nil, 0, err
	}

	return &s, rev, nil
}

func (m clusterHelper) DeleteScanner(id string) error {
	key := share.CLUSScannerStatsKey(id)
	if err := cluster.Delete(key); err != nil {
		log.WithError(err).Warn("Failed to delete scanner stats key")
	}
	key = share.CLUSScannerKey(id)
	return cluster.Delete(key)
}

func (m clusterHelper) IterateScannerDB(store string, fn func(*share.CLUSScannerDB) error) (int, error) {
	keys, err := cluster.GetStoreKeys(store)
	if err != nil {
		return 0, fmt.Errorf("failed to list scanner db keys for %s: %w", store, err)
	}
	total := 0
	for _, key := range keys {
		value, _, err := m.get(key)
		if err != nil {
			return 0, fmt.Errorf("failed to read scanner db key %s: %w", key, err)
		}
		if value != nil {
			var slot share.CLUSScannerDB
			uzb := utils.GunzipBytes(value)
			if uzb == nil {
				return 0, fmt.Errorf("failed to unzip scanner db key %s", key)
			}
			if err := json.Unmarshal(uzb, &slot); err != nil {
				return 0, fmt.Errorf("failed to decode scanner db key %s: %w", key, err)
			}
			total += len(slot.CVEDB)
			if err := fn(&slot); err != nil {
				return 0, fmt.Errorf("failed to process scanner db slot %s: %w", key, err)
			}
		}
	}
	return total, nil
}

func (m clusterHelper) GetAvailableScanners() []share.CLUSScanner {
	scanners := make([]share.CLUSScanner, 0)
	if keys, err := cluster.GetStoreKeys(share.CLUSScannerStore); err == nil {
		for _, key := range keys {
			var scanner share.CLUSScanner
			value, _, err := m.get(key)
			if err != nil {
				log.WithFields(log.Fields{"key": key, "error": err}).Error("Failed to get scanner")
				continue
			}
			if value != nil {
				if err := nvJsonUnmarshal(key, value, &scanner); err != nil {
					log.WithFields(log.Fields{"key": key, "error": err}).Error("Failed to unmarshal scanner")
					continue
				}
				if scanner.ID != share.CLUSScannerDBVersionID {
					scanners = append(scanners, scanner)
				}
			}
		}
	}

	return scanners
}

func (m clusterHelper) PickLeastLoadedScanner() (*share.CLUSScanner, error) {
	scanners := m.GetAvailableScanners()
	if len(scanners) == 0 {
		return nil, share.ErrNoScannerFound
	}

	// To minimize CAS conflicts and improve fairness, sort scanners by ScanCredit (descending).
	// This ensures we try to consume credits from the most available scanner first.
	slices.SortFunc(scanners, func(a, b share.CLUSScanner) int {
		return cmp.Compare(b.ScanCredit, a.ScanCredit)
	})

	for _, scanner := range scanners {
		selectedScanner, rev, err := m.GetScannerRev(scanner.ID)
		if err != nil {
			log.WithFields(log.Fields{"error": err, "scanner": scanner.ID}).Error("Failed to get scanner")
			continue
		}

		if selectedScanner.ScanCredit <= 0 {
			continue
		}

		selectedScanner.ScanCredit--

		// Update the scanner in KV store
		key := share.CLUSScannerKey(selectedScanner.ID)
		value, err := json.Marshal(selectedScanner)
		if err != nil {
			return nil, err
		}

		// If we fail to update the scanner's credit (due to CAS conflict or any store error),
		// skip this scanner and try the next one with highest remaining credit.
		if err := cluster.PutRev(key, value, rev); err != nil {
			log.WithFields(log.Fields{"error": err, "scanner": selectedScanner.ID}).Error("Failed to update scanner credit")
			continue
		}

		if err := m.TrackCreditAcquisition(m.id, selectedScanner.ID, selectedScanner.MaxConcurrentScansPerScanner, CreditActionAcquire); err != nil {
			log.WithFields(log.Fields{"error": err, "scanner": selectedScanner.ID}).Error("Failed to track credit acquisition")

			// Release the credit back to the scanner
			releaseCreditErr := m.ReleaseScanCredit(selectedScanner.ID, 1)
			if releaseCreditErr != nil {
				log.WithFields(log.Fields{"error": releaseCreditErr, "scanner": selectedScanner.ID}).Error("Failed to release scanner credit")
			}
			return nil, releaseCreditErr
		}

		return selectedScanner, nil
	}

	return nil, share.ErrNoScannerAvailable
}

func (m clusterHelper) ReleaseScanCredit(scannerId string, releaseCredit int) error {
	key := share.CLUSScannerKey(scannerId)
	for retry := 0; retry < m.maxScanCreditRetries; retry++ {
		// Get current scanner state with revision
		scanner, rev, err := m.GetScannerRev(scannerId)
		if err != nil {
			// Check if scanner was deleted (object not found)
			if errors.Is(err, common.ErrObjectNotFound) {
				// Scanner has been deleted - credit is implicitly released with the scanner
				log.WithFields(log.Fields{"scanner": scannerId}).Debug("Scanner not found during credit release, likely deleted")
				return nil
			}

			// Network error or other temporary failure - retry with backoff
			log.WithFields(log.Fields{"error": err, "scanner": scannerId}).Warn("Failed to get scanner, retrying")
			continue
		}

		// Increment credit, ensuring it doesn't exceed max
		scanner.ScanCredit = min(scanner.ScanCredit+releaseCredit, scanner.MaxConcurrentScansPerScanner)

		// Attempt to update using CAS (PutRev)
		value, err := json.Marshal(scanner)
		if err != nil {
			log.WithFields(log.Fields{"error": err, "scanner": scannerId}).Error("Failed to marshal scanner")
			return err
		}

		// Use PutRev for atomic compare-and-swap
		if err := cluster.PutRev(key, value, rev); err != nil {
			if errors.Is(err, cluster.ErrPutCAS) {
				// CAS failed - either revision mismatch or scanner was deleted
				// Both cases are handled by retrying (scanner deletion will be caught in next iteration)
				log.WithFields(log.Fields{"error": err, "scanner": scannerId}).Warn("Failed to release scanner credit, retrying")
				continue
			}
			return err
		}

		if err := m.TrackCreditAcquisition(m.id, scannerId, scanner.MaxConcurrentScansPerScanner, CreditActionRelease); err != nil {
			log.WithFields(log.Fields{"error": err, "scanner": scannerId}).Error("Failed to track credit acquisition")
			return err
		}

		return nil
	}

	return fmt.Errorf("failed to release scanner credit after %d retries", m.maxScanCreditRetries)
}

func (m clusterHelper) InitCreditOwners() error {
	key := share.CLUSScannerCreditOwnerKey(m.id)
	return cluster.Put(key, []byte("{}"))
}

// TrackCreditAcquisition records or removes a controller's ownership of scanner credits.
func (m clusterHelper) TrackCreditAcquisition(controllerID, scannerID string, maxConcurrentScansPerScanner int, action CreditAction) error {
	key := share.CLUSScannerCreditOwnerKey(controllerID)

	for i := 0; i < m.maxScanCreditRetries; i++ {
		scanners := make(map[string]int)
		value, rev, err := m.get(key)
		if err != nil && !errors.Is(err, common.ErrObjectNotFound) {
			return err
		}

		if len(value) > 0 {
			if err := json.Unmarshal(value, &scanners); err != nil {
				return err
			}
		}

		switch action {
		case CreditActionAcquire:
			// Acquire credit: increment the controller's credit for this scanner.
			// Return an error if this would exceed maxConcurrentScansPerScanner.
			current, ok := scanners[scannerID]
			if !ok {
				current = 0 // no entry yet, start from 0
			}

			if current >= maxConcurrentScansPerScanner {
				return fmt.Errorf("credit out of bounds for scanner %s: %d >= max %d",
					scannerID, current+1, maxConcurrentScansPerScanner)
			}

			scanners[scannerID] = current + 1

		case CreditActionRelease:
			// Release credit: decrement the controller's credit for this scanner.
			// Return an error if there is no existing credit to release.
			current, ok := scanners[scannerID]
			if !ok || current == 0 {
				return fmt.Errorf("release credit out of bounds for scanner %s: current=%d",
					scannerID, current)
			}

			scanners[scannerID] = current - 1

		default:
			return fmt.Errorf("unknown credit action: %v", action)
		}

		value, err = json.Marshal(scanners)
		if err != nil {
			return err
		}

		if err := cluster.PutRev(key, value, rev); err != nil {
			if !errors.Is(err, cluster.ErrPutCAS) {
				log.WithFields(log.Fields{
					"error":      err,
					"controller": controllerID,
					"scanner":    scannerID,
					"action":     action,
				}).Warn("Failed to update credit ownership, retrying")
			}
			continue
		}
		return nil
	}
	return common.ErrAtomicWriteFail
}

func (m clusterHelper) RecoverOrphanedCredits(controllerId string) error {
	key := share.CLUSScannerCreditOwnerKey(controllerId)

	scanners := make(map[string]int)
	value, _, err := m.get(key)

	if err != nil {
		return err
	}

	if value == nil {
		return common.ErrEmptyValue
	}

	err = json.Unmarshal(value, &scanners)
	if err != nil {
		return err
	}

	// Return the ownership to the scanner
	for scannerID, credit := range scanners {
		err = m.ReleaseScanCredit(scannerID, credit)
		if err != nil {
			return err
		}
	}

	return cluster.Delete(key)
}

// Compliance Profile
func (m clusterHelper) GetAllComplianceProfiles(acc *access.AccessControl) []*share.CLUSComplianceProfile {
	cps := make([]*share.CLUSComplianceProfile, 0)

	keys, err := cluster.GetStoreKeys(share.CLUSConfigComplianceProfileStore)
	if err != nil {
		log.WithError(err).Warn("Failed to get compliance profile store keys")
	}
	for _, key := range keys {
		value, _, err := m.get(key)
		if err != nil {
			log.WithError(err).Warn("failed to get compliance profile")
		}
		if value != nil {
			var cp share.CLUSComplianceProfile
			if err := nvJsonUnmarshal(key, value, &cp); err != nil {
				log.WithError(err).Warn("failed to unmarshal")
				continue
			}

			if !acc.Authorize(&cp, nil) {
				continue
			}

			cps = append(cps, &cp)
		}
	}

	return cps
}

func (m clusterHelper) GetComplianceProfile(name string, acc *access.AccessControl) (*share.CLUSComplianceProfile, uint64, error) {
	key := share.CLUSComplianceProfileKey(name)
	value, rev, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get compliance profile")
	}
	if value != nil {
		var cp share.CLUSComplianceProfile
		if err := nvJsonUnmarshal(key, value, &cp); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}

		if !acc.Authorize(&cp, nil) {
			return nil, 0, common.ErrObjectAccessDenied
		}

		return &cp, rev, nil
	}
	return nil, 0, common.ErrObjectNotFound
}

func (m clusterHelper) PutComplianceProfile(cp *share.CLUSComplianceProfile, rev *uint64) error {
	key := share.CLUSComplianceProfileKey(cp.Name)
	value, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	if rev == nil {
		return cluster.Put(key, value)
	} else {
		return cluster.PutRev(key, value, *rev)
	}
}

func (m clusterHelper) PutComplianceProfileIfNotExist(cp *share.CLUSComplianceProfile) error {
	key := share.CLUSComplianceProfileKey(cp.Name)
	value, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	return cluster.PutIfNotExist(key, value, false)
}

// Vulnerability Profile
func (m clusterHelper) GetAllVulnerabilityProfiles(acc *access.AccessControl) []*share.CLUSVulnerabilityProfile {
	cps := make([]*share.CLUSVulnerabilityProfile, 0)

	keys, err := cluster.GetStoreKeys(share.CLUSConfigVulnerabilityProfileStore)
	if err != nil {
		log.WithError(err).Warn("failed to get vulnerability profile store keys")
	}
	for _, key := range keys {
		value, _, err := m.get(key)
		if err != nil {
			log.WithError(err).Warn("failed to get vulnerability profile")
		}
		if value != nil {
			var cp share.CLUSVulnerabilityProfile
			if err := nvJsonUnmarshal(key, value, &cp); err != nil {
				log.WithError(err).Warn("failed to unmarshal")
				continue
			}

			if !acc.Authorize(&cp, nil) {
				continue
			}

			cps = append(cps, &cp)
		}
	}

	return cps
}

func (m clusterHelper) GetVulnerabilityProfile(name string, acc *access.AccessControl) (*share.CLUSVulnerabilityProfile, uint64, error) {
	key := share.CLUSVulnerabilityProfileKey(name)
	value, rev, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get vulnerability profile from cluster")
	}
	if value != nil {
		var cp share.CLUSVulnerabilityProfile
		if err := nvJsonUnmarshal(key, value, &cp); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}

		if !acc.Authorize(&cp, nil) {
			return nil, 0, common.ErrObjectAccessDenied
		}

		return &cp, rev, nil
	}
	return nil, 0, common.ErrObjectNotFound
}

func (m clusterHelper) PutVulnerabilityProfile(cp *share.CLUSVulnerabilityProfile, rev *uint64) error {
	key := share.CLUSVulnerabilityProfileKey(cp.Name)
	value, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	if rev == nil {
		return cluster.Put(key, value)
	} else {
		return cluster.PutRev(key, value, *rev)
	}
}

func (m clusterHelper) PutVulnerabilityProfileIfNotExist(cp *share.CLUSVulnerabilityProfile) error {
	key := share.CLUSVulnerabilityProfileKey(cp.Name)
	value, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	return cluster.PutIfNotExist(key, value, false)
}

// Registry Scan
func (m clusterHelper) PutRegistryImageSummary(name, id string, sum *share.CLUSRegistryImageSummary) error {
	key := share.CLUSRegistryImageStateKey(name, id)
	value, err := json.Marshal(sum)
	if err != nil {
		return err
	}
	return cluster.Put(key, value)
}

func (m clusterHelper) GetRegistryImageSummary(name, id string) *share.CLUSRegistryImageSummary {
	key := share.CLUSRegistryImageStateKey(name, id)
	if value, err := cluster.Get(key); err == nil && value != nil {
		var summary share.CLUSRegistryImageSummary
		if err := nvJsonUnmarshal(key, value, &summary); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return &summary
	}
	return nil
}

// called only on master cluster
func (m clusterHelper) UpdateFedScanDataRevisions(regOp, scanDataOp, regName, id string) error {
	var err error
	retry := 0
	isForRepo := false
	if regName == common.RegistryRepoScanName {
		// whenever scan summary for an image under "_repo_scan" repo is updated/deleted on master cluster, we increase "fed._repo_scan" repo's revision
		regName = common.RegistryFedRepoScanName
		isForRepo = true
	} else if !strings.HasPrefix(regName, api.FederalGroupPrefix) {
		return nil
	}
	key := share.CLUSScanStateKey(share.CLUSFedScanDataRevSubKey)
	for retry < 3 {
		scanRevs, rev, err := m.GetFedScanRevisions()
		if err != nil {
			return err
		}
		if regOp != "" {
			// there is fed registry configuration change
			scanRevs.RegConfigRev += 1
			if scanRevs.RegConfigRev == 0 {
				scanRevs.RegConfigRev += 1
			}
			if regOp == resource.Delete {
				if isForRepo {
					// "fed._repo_scan" repo actually is "_repo_scan" repo on master cluster. it can never be deleted by users
				} else {
					delete(scanRevs.ScannedRegRevs, regName)
				}
			}
		}
		if scanDataOp != "" && id != "" {
			// there is scan result change for an image in a fed registry/repo
			if isForRepo {
				scanRevs.ScannedRepoRev += 1
				if scanRevs.ScannedRepoRev == 0 {
					scanRevs.ScannedRepoRev += 1
				}
			} else {
				rev := scanRevs.ScannedRegRevs[regName] + 1
				if rev == 0 {
					rev += 1
				}
				scanRevs.ScannedRegRevs[regName] = rev
			}
		}

		value, err := json.Marshal(&scanRevs)
		if err != nil {
			return err
		}
		if err = cluster.PutRev(key, value, rev); err == nil {
			break
		}
		retry++
	}
	if retry >= 3 {
		log.WithFields(log.Fields{"regName": regName, "error": err}).Error()
	}

	return err
}

func (m clusterHelper) DeleteRegistryImageSummaryAndReport(name, id, fedRole string) error {
	// Delete the report (and its chunks) first. If that fails, the summary stays,
	// so the next cleanup selects the image again instead of leaking the report.
	if err := deleteReport(share.CLUSRegistryImageDataKey(name, id)); err != nil {
		return err
	}
	if err := kvDelete(share.CLUSRegistryImageStateKey(name, id)); err != nil {
		return err
	}

	if fedRole == api.FedRoleMaster {
		if err := m.UpdateFedScanDataRevisions("", resource.Delete, name, id); err != nil {
			log.WithError(err).Warn("Failed to update fed scan data revisions after delete")
		}
	}

	if m.persist {
		if err := deleteRegistryImageSummary(name, id); err != nil {
			log.WithError(err).Warn("failed to delete registry image summary")
		}
		if err := deleteRegistryImageReport(name, id); err != nil {
			log.WithError(err).Warn("failed to delete registry image report")
		}
	}

	return nil
}

// reportSaveBackoff is the sleep between attempts to save a report and its
// summary; len+1 attempts in total. The registry caller holds its state lock,
// so it stays short.
var reportSaveBackoff = []time.Duration{time.Second, 2 * time.Second}

// reportSleep is overridden in unit tests.
var reportSleep = time.Sleep

// ErrScanReportSuperseded is returned when another save changed the image's
// summary during this one. The other save's summary is left in place, so the
// caller must not overwrite it, for example with a Failed status.
var ErrScanReportSuperseded = errors.New("scan summary was changed by another save")

// claimSummary writes the Scanning marker at stateKey with a check-and-set on
// rev, the summary's revision before the first attempt. On a conflict the
// summary is still this save's if it holds the marker: an earlier attempt, or a
// put whose response was lost, wrote it.
func claimSummary(stateKey string, vMarker []byte, rev uint64) error {
	err := kvPutRev(stateKey, vMarker, rev)
	if !errors.Is(err, cluster.ErrPutCAS) {
		return err
	}
	cur, _, err := kvGetRev(stateKey)
	if err != nil && !errors.Is(err, cluster.ErrKeyNotFound) {
		return err
	}
	if !bytes.Equal(cur, vMarker) {
		return ErrScanReportSuperseded
	}
	return nil
}

// markerRev returns the summary's revision if it still holds this save's marker.
func markerRev(stateKey string, vMarker []byte) (uint64, error) {
	cur, rev, err := kvGetRev(stateKey)
	if errors.Is(err, cluster.ErrKeyNotFound) {
		return 0, ErrScanReportSuperseded
	} else if err != nil {
		return 0, err
	}
	if !bytes.Equal(cur, vMarker) {
		return 0, ErrScanReportSuperseded
	}
	return rev, nil
}

// putRegistryImageSummaryAndReportOnce marks the summary Scanning, writes the
// report (chunks, then pointer), and then writes the summary. A reader sees the
// final summary only after its report is committed. If a step fails, the stored
// summary is the marker or the previous one, never a Finished summary beside a
// report it doesn't describe.
//
// A save that lost the repo scan lock keeps running, so every summary write is
// a check-and-set. The report is published only while the summary still holds
// this save's marker, and the final summary is written on the marker's
// revision. If another save changed the summary meanwhile, nothing more is
// written and ErrScanReportSuperseded is returned.
func (m clusterHelper) putRegistryImageSummaryAndReportOnce(dataKey, stateKey string, zbRpt, vMarker, vSum []byte, sumRev uint64) error {
	if err := claimSummary(stateKey, vMarker, sumRev); err != nil {
		return err
	}
	var rev uint64
	guard := func() (err error) {
		rev, err = markerRev(stateKey, vMarker)
		return err
	}
	if err := putReportGuarded(dataKey, zbRpt, guard); err != nil {
		return err
	}
	if err := kvPutRev(stateKey, vSum, rev); err != nil {
		if !errors.Is(err, cluster.ErrPutCAS) {
			return err
		}
		// cluster.PutRev retries a put whose response was lost, and the retry
		// conflicts with the put that committed. The save succeeded if the
		// summary holds what it wrote.
		cur, _, rerr := kvGetRev(stateKey)
		if rerr != nil && !errors.Is(rerr, cluster.ErrKeyNotFound) {
			return rerr
		}
		if !bytes.Equal(cur, vSum) {
			return ErrScanReportSuperseded
		}
	}
	return nil
}

// putFailedSummary marks a failed save's image with the failed summary, so it
// doesn't stay Finished beside a report it may not describe. The summary is
// written only while it is still this save's: it holds the save's marker, or it
// is unchanged since the save began (sumRev). The write is a check-and-set on
// that revision, so a summary another save writes meanwhile is kept.
func putFailedSummary(stateKey string, failed *share.CLUSRegistryImageSummary, vMarker []byte, sumRev uint64) {
	vFailed, err := json.Marshal(failed)
	if err != nil {
		log.WithError(err).Warn("failed to encode failed scan summary")
		return
	}
	cur, rev, err := kvGetRev(stateKey)
	if err != nil && !errors.Is(err, cluster.ErrKeyNotFound) {
		log.WithFields(log.Fields{"key": stateKey, "error": err}).Error("failed to read scan summary")
		return
	}
	if !bytes.Equal(cur, vMarker) && rev != sumRev {
		log.WithField("key", stateKey).Info("scan summary was changed by another save; not marking it failed")
		return
	}
	if err := kvPutRev(stateKey, vFailed, rev); err != nil {
		log.WithFields(log.Fields{"key": stateKey, "error": err}).Error("failed to mark scan summary failed")
	}
}

// PutRegistryImageSummaryAndReport saves an image's report and summary. If the
// save fails and failed is not nil, the image is marked with failed instead,
// unless another save changed its summary meanwhile.
func (m clusterHelper) PutRegistryImageSummaryAndReport(name, id, fedRole string, sum *share.CLUSRegistryImageSummary, report *share.CLUSScanReport, failed *share.CLUSRegistryImageSummary) error {
	var buf bytes.Buffer
	enc := gob.NewEncoder(&buf)
	if err := enc.Encode(report); err != nil {
		return fmt.Errorf("failed to encode scan report: %w", err)
	}
	zbRpt := utils.GzipBytes(buf.Bytes())
	vSum, err := json.Marshal(sum)
	if err != nil {
		return err
	}
	marker := *sum
	marker.Status = api.ScanStatusScanning
	vMarker, err := json.Marshal(&marker)
	if err != nil {
		return err
	}

	// Each step is a single-key write, with no transaction. A failed attempt can
	// leave either report in place, but never under a Finished summary, so the
	// whole sequence is retried, unless another save replaced the summary.
	dataKey := share.CLUSRegistryImageDataKey(name, id)
	stateKey := share.CLUSRegistryImageStateKey(name, id)
	var sumRev uint64
	haveRev := false
	for i := 0; ; i++ {
		if !haveRev {
			_, sumRev, err = kvGetRev(stateKey)
			haveRev = err == nil || errors.Is(err, cluster.ErrKeyNotFound)
		}
		if haveRev {
			err = m.putRegistryImageSummaryAndReportOnce(dataKey, stateKey, zbRpt, vMarker, vSum, sumRev)
		}
		if err == nil {
			break
		}
		if errors.Is(err, ErrScanReportSuperseded) || i >= len(reportSaveBackoff) {
			if failed != nil && haveRev {
				putFailedSummary(stateKey, failed, vMarker, sumRev)
			}
			return fmt.Errorf("failed to store scan report: %w", err)
		}
		log.WithFields(log.Fields{"key": dataKey, "attempt": i + 1, "error": err}).Warn("failed to store scan report, retrying")
		reportSleep(reportSaveBackoff[i])
	}

	if fedRole == api.FedRoleMaster {
		if err := m.UpdateFedScanDataRevisions("", resource.Update, name, id); err != nil {
			log.WithError(err).Warn("Failed to update fed scan data revisions after update")
		}
	}

	if m.persist {
		if err := writeRegistryImageSummary(name, id, vSum); err != nil {
			log.WithError(err).Warn("failed to write registry image summary")
		}
		if err := writeRegistryImageReport(name, id, zbRpt); err != nil {
			log.WithError(err).Warn("failed to write registry image report")
		}
	}

	return nil
}

func (m clusterHelper) GetFedScanRevisions() (share.CLUSFedScanRevisions, uint64, error) {
	var scanRevs share.CLUSFedScanRevisions

	key := share.CLUSScanStateKey(share.CLUSFedScanDataRevSubKey)
	value, rev, err := m.get(key)
	if err != nil {
		return scanRevs, 0, err
	}

	if err := nvJsonUnmarshal(key, value, &scanRevs); err != nil {
		log.WithError(err).Warn("failed to unmarshal cluster value")
	}
	if scanRevs.ScannedRegRevs == nil {
		scanRevs.ScannedRegRevs = make(map[string]uint64)
	}

	return scanRevs, rev, nil
}

func (m clusterHelper) PutFedScanRevisions(scanRevs *share.CLUSFedScanRevisions, rev *uint64) error {
	key := share.CLUSScanStateKey(share.CLUSFedScanDataRevSubKey)
	value, err := json.Marshal(&scanRevs)
	if err != nil {
		return err
	}
	if rev != nil {
		return cluster.PutRev(key, value, *rev)
	} else {
		return cluster.Put(key, value)
	}
}

func (m clusterHelper) GetRegistry(name string, acc *access.AccessControl) (*share.CLUSRegistryConfig, uint64, error) {
	key := share.CLUSRegistryConfigKey(name)
	value, rev, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get registry config from cluster")
	}
	if value != nil {
		var cfg share.CLUSRegistryConfig
		if err := nvJsonUnmarshal(key, value, &cfg); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}

		if !acc.Authorize(&cfg, nil) {
			return nil, 0, common.ErrObjectAccessDenied
		}

		return &cfg, rev, nil
	}
	return nil, 0, common.ErrObjectNotFound
}

func (m clusterHelper) GetAllRegistry(scope string) []*share.CLUSRegistryConfig {
	configs := make([]*share.CLUSRegistryConfig, 0)

	var getLocal, getFed bool
	switch scope {
	case share.ScopeLocal:
		getLocal = true
	case share.ScopeFed:
		getFed = true
	case share.ScopeAll:
		getLocal = true
		getFed = true
	}
	if keys, err := cluster.GetStoreKeys(share.CLUSConfigRegistryStore); err == nil {
		for _, key := range keys {
			name := share.CLUSKeyNthToken(key, 3)
			if strings.HasPrefix(name, api.FederalGroupPrefix) {
				// "fed.xxx" registry
				if !getFed {
					continue
				}
			} else {
				// "xxx" registry
				if !getLocal {
					continue
				}
			}
			var config share.CLUSRegistryConfig
			value, _, err := m.get(key)
			if err != nil {
				log.WithError(err).Warn("failed to get registry config from cluster")
			}
			if value != nil {
				if err := nvJsonUnmarshal(key, value, &config); err != nil {
					log.WithError(err).Warn("failed to unmarshal cluster value")
				}
				configs = append(configs, &config)
			}
		}
	}
	return configs
}

func (m clusterHelper) PutRegistry(config *share.CLUSRegistryConfig, rev uint64) error {
	key := share.CLUSRegistryConfigKey(config.Name)
	value, err := enc.Marshal(config)
	if err != nil {
		return fmt.Errorf("failed to marshal registry config: %w", err)
	}
	return cluster.PutRev(key, value, rev)
}

func (m clusterHelper) PutRegistryIfNotExist(config *share.CLUSRegistryConfig) error {
	key := share.CLUSRegistryConfigKey(config.Name)
	value, err := enc.Marshal(config)
	if err != nil {
		return fmt.Errorf("failed to marshal registry config: %w", err)
	}
	if m.persist {
		if err := createRegistryDir(config.Name); err != nil {
			log.WithError(err).Warn("failed to create registry dir")
		}
	}
	return cluster.PutIfNotExist(key, value, true)
}

func (m clusterHelper) DeleteRegistry(txn *cluster.ClusterTransact, name string) error {
	key1 := share.CLUSRegistryConfigKey(name)
	key2 := share.CLUSRegistryStateKey(name)
	if txn == nil {
		if err := cluster.Delete(key1); err != nil {
			log.WithError(err).Warn("Failed to delete registry config key")
		}
		if err := cluster.Delete(key2); err != nil {
			log.WithError(err).Warn("Failed to delete registry state key")
		}
	} else {
		txn.Delete(key1)
		txn.Delete(key2)
	}
	if m.persist {
		if err := deleteRegistryDir(name); err != nil {
			log.WithError(err).Warn("failed to delete registry dir")
		}
	}
	return nil
}

func (m clusterHelper) PutRegistryState(name string, state *share.CLUSRegistryState) error {
	key := share.CLUSRegistryStateKey(name)
	value, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return cluster.Put(key, value)
}

func (m clusterHelper) GetRegistryState(name string) *share.CLUSRegistryState {
	key := share.CLUSRegistryStateKey(name)
	value, _, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get registry state")
	}
	if len(value) > 0 {
		var state share.CLUSRegistryState
		if err := nvJsonUnmarshal(key, value, &state); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return &state
	}
	return nil
}

func (m clusterHelper) DeleteRegistryKeys(name string) error {
	txn := cluster.Transact()
	defer txn.Close()

	store := share.CLUSRegistryImageStateStore(name)
	if keys, err := cluster.GetStoreKeys(store); err == nil {
		for _, key := range keys {
			txn.Delete(key)
		}
	}
	txn.Delete(store)

	store = share.CLUSRegistryImageDataStore(name)
	if keys, err := cluster.GetStoreKeys(store); err == nil {
		for _, key := range keys {
			txn.Delete(key)
		}
	}
	txn.Delete(store)

	if ok, err := txn.Apply(); err != nil {
		return err
	} else if !ok {
		return common.ErrAtomicWriteFail
	}

	return nil
}

func (m clusterHelper) GetScanState(key string) *share.CLUSScanState {
	value, _, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get scan state")
	}
	if len(value) > 0 {
		var state share.CLUSScanState
		if err := nvJsonUnmarshal(key, value, &state); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return &state
	}
	return nil
}

func (m clusterHelper) GetScanReport(key string) *share.CLUSScanReport {
	report, err := m.ReadScanReport(key)
	if err != nil {
		log.WithFields(log.Fields{"key": key, "error": err}).Warn("failed to get scan report")
	}
	return report
}

// ReadScanReport returns the report stored at key, or nil without an error if
// there is none.
func (m clusterHelper) ReadScanReport(key string) (*share.CLUSScanReport, error) {
	// Resolve the report via getReport, which handles both layouts: a single gzip
	// value, and a pointer to chunks. Chunks hold raw gzipped bytes (scan-data keys
	// are not auto-unzipped by m.get).
	value, err := getReport(key)
	if errors.Is(err, cluster.ErrKeyNotFound) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if len(value) == 0 {
		return nil, nil
	}
	uzb := utils.GunzipBytes(value)
	if uzb == nil {
		return nil, errors.New("failed to decompress scan report")
	}

	var report share.CLUSScanReport

	{
		buf := bytes.NewBuffer(uzb)
		dec := gob.NewDecoder(buf)
		if err := dec.Decode(&report); err == nil {
			return &report, nil
		}
	}

	if err := nvJsonUnmarshal(key, uzb, &report); err != nil {
		return nil, fmt.Errorf("failed to unmarshal scan report: %w", err)
	}
	log.WithFields(log.Fields{"key": key}).Debug("Convert json scan report")
	var buf bytes.Buffer
	enc := gob.NewEncoder(&buf)
	if err := enc.Encode(&report); err != nil {
		log.WithError(err).Warn("Failed to encode scan report for migration")
	} else {
		zb := utils.GzipBytes(buf.Bytes())
		if err := cluster.PutQuiet(key, zb); err != nil {
			log.WithError(err).Warn("Failed to store migrated scan report")
		}
	}
	return &report, nil
}

func (m clusterHelper) GetAllFileMonitorProfile() map[string]*share.CLUSFileMonitorProfile {
	confs := make(map[string]*share.CLUSFileMonitorProfile, 0)

	store := share.CLUSConfigFileMonitorStore
	keys, err := cluster.GetStoreKeys(store)
	if err != nil {
		log.WithError(err).Warn("failed to get file monitor profile store keys")
	}
	for _, key := range keys {
		name := share.CLUSFileMonitorKey2Group(key)
		value, _, err := m.get(key)
		if err != nil {
			log.WithError(err).Warn("failed to get file monitor profile")
		}
		if value != nil {
			var conf share.CLUSFileMonitorProfile
			if err := nvJsonUnmarshal(key, value, &conf); err != nil {
				log.WithError(err).Warn("failed to unmarshal cluster value")
			}

			confs[name] = &conf
		}
	}
	return confs
}

func (m clusterHelper) GetAllFileMonitorProfileSubKeys(scope string) utils.Set {
	return getAllSubKeys(scope, share.CLUSConfigFileMonitorStore)
}

func (m clusterHelper) GetFileMonitorProfile(name string) (*share.CLUSFileMonitorProfile, uint64) {
	var conf share.CLUSFileMonitorProfile

	key := share.CLUSFileMonitorKey(name)
	value, rev, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get file monitor profile")
	}
	if value != nil {
		if err := nvJsonUnmarshal(key, value, &conf); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return &conf, rev
	}
	return nil, 0
}

func (m clusterHelper) PutFileMonitorProfile(name string, conf *share.CLUSFileMonitorProfile, rev uint64) error {
	key := share.CLUSFileMonitorKey(name)
	value, err := json.Marshal(conf)
	if err != nil {
		return err
	}
	if err := m.DuplicateNetworkKey(key, value); err != nil {
		return err
	}
	if rev == 0 {
		return cluster.Put(key, value)
	}
	return cluster.PutRev(key, value, rev)
}

func (m clusterHelper) PutFileMonitorProfileIfNotExist(name string, conf *share.CLUSFileMonitorProfile) error {
	key := share.CLUSFileMonitorKey(name)
	value, err := json.Marshal(conf)
	if err != nil {
		return err
	}
	if err := m.DuplicateNetworkKeyIfNotExist(key, value); err != nil {
		return err
	}
	return cluster.PutIfNotExist(key, value, true)
}

func (m clusterHelper) PutFileMonitorProfileTxn(txn *cluster.ClusterTransact, name string, conf *share.CLUSFileMonitorProfile) error {
	key := share.CLUSFileMonitorKey(name)
	value, err := json.Marshal(conf)
	if err != nil {
		return err
	}
	txn.Put(key, value)
	if err := m.DuplicateNetworkKeyTxn(txn, key, value); err != nil {
		return err
	}
	return nil
}

func (m clusterHelper) DeleteFileMonitorTxn(txn *cluster.ClusterTransact, name string) error {
	key1 := share.CLUSFileMonitorKey(name)
	key2 := share.CLUSFileMonitorNetworkKey(name)
	if txn == nil {
		if err := cluster.Delete(key1); err != nil {
			log.WithError(err).Warn("Failed to delete file monitor key")
		}
		return cluster.Delete(key2)
	} else {
		txn.Delete(key1)
		txn.Delete(key2)
		return nil
	}
}

func (m clusterHelper) GetFileAccessRule(name string) (*share.CLUSFileAccessRule, uint64) {
	var conf share.CLUSFileAccessRule

	key := share.CLUSFileAccessRuleKey(name)
	value, rev, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get file access rule")
	}
	if value != nil {
		if err := nvJsonUnmarshal(key, value, &conf); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return &conf, rev
	}
	return nil, 0
}

func (m clusterHelper) PutFileAccessRule(name string, conf *share.CLUSFileAccessRule, rev uint64) error {
	key := share.CLUSFileAccessRuleKey(name)
	conf.Group = name
	value, err := json.Marshal(conf)
	if err != nil {
		return err
	}
	// To suppress extensive logging
	// log.WithFields(log.Fields{"key": key, "rev": rev, "group": conf.Group, "filters": conf.Filters, "crds": len(conf.FiltersCRD)}).Debug()
	// log.WithFields(log.Fields{"value": string(value)}).Debug("GRP:")
	if err := m.DuplicateNetworkKey(key, value); err != nil {
		return err
	}
	return cluster.PutQuietRev(key, value, rev)
}

func (m clusterHelper) PutFileAccessRuleIfNotExist(name string, conf *share.CLUSFileAccessRule) error {
	key := share.CLUSFileAccessRuleKey(name)
	conf.Group = name
	value, err := json.Marshal(conf)
	if err != nil {
		return err
	}
	if err := m.DuplicateNetworkKeyIfNotExist(key, value); err != nil {
		return err
	}
	return cluster.PutIfNotExist(key, value, true)
}

func (m clusterHelper) PutFileAccessRuleTxn(txn *cluster.ClusterTransact, name string, conf *share.CLUSFileAccessRule) error {
	key := share.CLUSFileAccessRuleKey(name)
	conf.Group = name
	value, err := json.Marshal(conf)
	if err != nil {
		return err
	}
	txn.Put(key, value)
	if err := m.DuplicateNetworkKeyTxn(txn, key, value); err != nil {
		return err
	}
	return nil
}

func (m clusterHelper) DeleteFileAccessRule(name string) error {
	if err := cluster.Delete(share.CLUSFileAccessRuleKey(name)); err != nil {
		log.WithError(err).Warn("Failed to delete file access rule key")
	}
	return cluster.Delete(share.CLUSFileAccessRuleNetworkKey(name))
}

func (m clusterHelper) DeleteFileAccessRuleTxn(txn *cluster.ClusterTransact, name string) {
	txn.Delete(share.CLUSFileAccessRuleKey(name))
	txn.Delete(share.CLUSFileAccessRuleNetworkKey(name))
}

func (m clusterHelper) GetAllFileAccessRuleSubKeys(scope string) utils.Set {
	return getAllSubKeys(scope, share.CLUSConfigFileAccessRuleStore)
}

// Admission control. Retrieved cert's CaKeyNew/CaCertNew/KeyNew/CertNew are uncloaked, copied to CaKey/CaCert/Key/Cert, and then set to empty
func (m clusterHelper) GetAdmissionCertRev(svcName string) (*share.CLUSAdmissionCertCloaked, uint64) { // obsolete
	var store string
	switch svcName {
	case resource.NvAdmSvcName:
		store = share.CLUSConfigAdmissionControlStore
	case resource.NvCrdSvcName:
		store = share.CLUSConfigCrdStore
	}

	key := share.CLUSAdmissionCertKey(store, share.DefaultPolicyName)
	value, rev, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		var cert share.CLUSAdmissionCertCloaked
		if err := dec.Unmarshal(value, &cert); err != nil {
			log.WithFields(log.Fields{"err": err, "key": key}).Error("dec.Unmarshal")
		}
		cert.CaKey = []byte(cert.CaKeyNew)
		cert.CaCert = []byte(cert.CaCertNew)
		cert.Key = []byte(cert.KeyNew)
		cert.Cert = []byte(cert.CertNew)
		cert.CaKeyNew, cert.CaCertNew, cert.KeyNew, cert.CertNew = "", "", "", ""
		return &cert, rev
	}

	return nil, 0
}

func (m clusterHelper) GetObjectCertRev(cn string) (*share.CLUSX509Cert, uint64, error) {
	key := share.CLUSObjectCertKey(cn)
	value, rev, err := m.get(key)
	if err == nil && value == nil {
		err = fmt.Errorf("cert %s is not set", key)
	}
	if err != nil {
		log.WithFields(log.Fields{"cn": cn, "error": err}).Error()
		return nil, rev, err
	} else {
		var cert share.CLUSX509Cert
		if err := dec.Unmarshal(value, &cert); err != nil {
			log.WithFields(log.Fields{"err": err, "key": key}).Error("dec.Unmarshal")
		}
		return &cert, rev, nil
	}
}

// returns pre-existing cert object in kv if it already in kv
func (m clusterHelper) PutObjectCert(cn, keyPath, certPath string, cert *share.CLUSX509Cert) error {
	key := share.CLUSObjectCertKey(cn)
	value, err := enc.Marshal(cert)
	if err != nil {
		return fmt.Errorf("failed to marshal cert %q: %w", cn, err)
	}
	err = cluster.PutIfNotExist(key, value, true)
	if err == nil {
		// don't know why: after rolling upgrade(replicas/maxSurge=3), there could be a short period that controller cannot get/put kv
		// (GetRev returns "Key not found" error & Put/PutRev return "CAS put error" & PutIfNotExist returns nil : is it because kv is not syned yet?)
		// so we get again to see whether kv is accessible
		certExisting, _, getErr := clusHelper.GetObjectCertRev(cn)
		if getErr != nil {
			log.WithError(getErr).Warn("Failed to get existing cert for confirmation")
		}
		if !certExisting.IsEmpty() {
			if cert.Key != certExisting.Key || cert.Cert != certExisting.Cert {
				var valid bool
				if cn != share.CLUSRootCAKey {
					valid = verifyWebServerCert(cn, []byte(certExisting.Cert))
				}
				if !valid {
					return cluster.Put(key, value)
				} else {
					log.WithFields(log.Fields{"cn": cn, "certChanged": cert.Cert != certExisting.Cert}).Info()
					err1 := os.WriteFile(keyPath, []byte(certExisting.Key), 0600)
					err2 := os.WriteFile(certPath, []byte(certExisting.Cert), 0600)
					if err1 == nil && err2 == nil {
						return nil
					} else {
						log.WithFields(log.Fields{"err1": err1, "err2": err2, "cn": cn}).Error("failed to write")
						err = fmt.Errorf("failed to write files")
					}
				}
			} else {
				return nil
			}
		} else {
			err = fmt.Errorf("cannot confirm success")
			log.WithFields(log.Fields{"cn": cn, "error": err}).Error()
		}
	}

	return err
}

// Store the key/cert into kv and return the result.
// This function, unlike PutObjectCert(), doesn't overwrite the existing cert file.
// If index == 0, it will not overwrite the data. (PutIfNotExist)
func (m clusterHelper) PutObjectCertMemory(cn string, in *share.CLUSX509Cert, out *share.CLUSX509Cert, index uint64) error {
	key := share.CLUSObjectCertKey(cn)
	value, err := enc.Marshal(in)
	if err != nil {
		return fmt.Errorf("failed to marshal cert %q: %w", cn, err)
	}
	err = cluster.PutRev(key, value, index)
	if err != nil {
		return err
	}

	if certExisting, _, err := clusHelper.GetObjectCertRev(cn); !certExisting.IsEmpty() {
		if out != nil {
			*out = *certExisting
		}
		return nil
	} else {
		return fmt.Errorf("cert is not there after PutIfNotExist: %w", err)
	}
}

func (m clusterHelper) GetAdmissionStateRev(svcName string) (*share.CLUSAdmissionState, uint64) {
	var store string
	switch svcName {
	case resource.NvAdmSvcName:
		store = share.CLUSConfigAdmissionControlStore
	case resource.NvCrdSvcName:
		store = share.CLUSConfigCrdStore
	}
	key := share.CLUSAdmissionStateKey(store, share.DefaultPolicyName)

	value, rev, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		var state share.CLUSAdmissionState
		if err := nvJsonUnmarshal(key, value, &state); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		if failurePolicy := state.FailurePolicy; failurePolicy != resource.FailLower && failurePolicy != resource.IgnoreLower {
			state.FailurePolicy = resource.IgnoreLower
		}
		if state.TimeoutSeconds < 1 || state.TimeoutSeconds > 30 {
			state.TimeoutSeconds = resource.DefTimeoutSeconds
		}
		if state.CfgType == 0 {
			state.CfgType = share.UserCreated
		}
		if svcName == resource.NvAdmSvcName {
			for _, ctrlState := range state.CtrlStates {
				ss := strings.Split(ctrlState.Uri, "/")
				if len(ss) >= 3 && ss[2] == admission.NvAdmValidateType {
					ss[2] = admission.UriAdmCtrlNvStatus
					ctrlState.NvStatusUri = strings.Join(ss, "/")
				}
			}
		}
		return &state, rev
	}

	return nil, 0
}

func getAdmCtrlPolicyName(ruleType string) string {
	var policyName string
	switch ruleType {
	case share.FedAdmCtrlExceptRulesType, share.FedAdmCtrlDenyRulesType:
		policyName = share.FedPolicyName
	default:
		policyName = share.DefaultPolicyName
	}
	return policyName
}

func (m clusterHelper) PutAdmissionRule(admType, ruleType string, rule *share.CLUSAdmissionRule) error {
	key := share.CLUSAdmissionRuleKey(getAdmCtrlPolicyName(ruleType), admType, ruleType, rule.ID)
	value, err := json.Marshal(rule)
	if err != nil {
		return err
	}
	if err := cluster.Put(key, value); err != nil {
		log.WithFields(log.Fields{"error": err}).Error("")
		return err
	}
	return nil
}

func (m clusterHelper) PutAdmissionStateRev(svcName string, state *share.CLUSAdmissionState, rev uint64) error {
	var store string
	switch svcName {
	case resource.NvAdmSvcName:
		store = share.CLUSConfigAdmissionControlStore
	case resource.NvCrdSvcName:
		store = share.CLUSConfigCrdStore
	}
	key := share.CLUSAdmissionStateKey(store, share.DefaultPolicyName)
	value, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if err := cluster.PutRev(key, value, rev); err != nil {
		log.WithFields(log.Fields{"error": err, "rev": rev}).Error("")
		return err
	}
	return nil
}

func (m clusterHelper) GetAdmissionRuleList(admType, ruleType string) ([]*share.CLUSRuleHead, error) {
	crhs := make([]*share.CLUSRuleHead, 0)
	key := share.CLUSAdmissionRuleListKey(getAdmCtrlPolicyName(ruleType), admType, ruleType)
	if value, _, err := m.get(key); value != nil {
		if err := nvJsonUnmarshal(key, value, &crhs); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return crhs, nil
	} else {
		return crhs, err
	}
}

func (m clusterHelper) GetAdmissionRule(admType, ruleType string, id uint32) *share.CLUSAdmissionRule {
	key := share.CLUSAdmissionRuleKey(getAdmCtrlPolicyName(ruleType), admType, ruleType, id)
	value, _, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		var rule share.CLUSAdmissionRule
		if err := nvJsonUnmarshal(key, value, &rule); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return &rule
	}

	return nil
}

func (m clusterHelper) PutAdmissionRuleList(admType, ruleType string, crhs []*share.CLUSRuleHead) error {
	key := share.CLUSAdmissionRuleListKey(getAdmCtrlPolicyName(ruleType), admType, ruleType)
	value, err := json.Marshal(crhs)
	if err != nil {
		return err
	}
	if err := cluster.Put(key, value); err != nil {
		log.WithFields(log.Fields{"error": err}).Error("")
		return err
	}
	return nil
}

func (m clusterHelper) DeleteAdmissionRule(admType, ruleType string, id uint32) error {
	key := share.CLUSAdmissionRuleKey(getAdmCtrlPolicyName(ruleType), admType, ruleType, id)
	return cluster.Delete(key)
}

func (m clusterHelper) GetAdmissionStatsRev() (*share.CLUSAdmissionStats, uint64) {
	stats := share.CLUSAdmissionStats{}
	key := share.CLUSAdmissionStatsKey(share.DefaultPolicyName)
	value, rev, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		if err := nvJsonUnmarshal(key, value, &stats); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return &stats, rev
	}

	return &stats, 0
}

func (m clusterHelper) PutAdmissionStatsRev(stats *share.CLUSAdmissionStats, rev uint64) error {
	key := share.CLUSAdmissionStatsKey(share.DefaultPolicyName)
	value, err := json.Marshal(stats)
	if err != nil {
		return err
	}
	if err := cluster.PutRev(key, value, rev); err != nil {
		log.WithFields(log.Fields{"error": err, "rev": rev}).Error("")
		return err
	}
	return nil
}

func (m clusterHelper) PutAdmissionRuleTxn(txn *cluster.ClusterTransact, admType, ruleType string, rule *share.CLUSAdmissionRule) error {
	key := share.CLUSAdmissionRuleKey(getAdmCtrlPolicyName(ruleType), admType, ruleType, rule.ID)
	value, err := json.Marshal(rule)
	if err != nil {
		return err
	}
	txn.Put(key, value)
	return nil
}

func (m clusterHelper) PutAdmissionRuleListTxn(txn *cluster.ClusterTransact, admType, ruleType string, crhs []*share.CLUSRuleHead) error {
	key := share.CLUSAdmissionRuleListKey(getAdmCtrlPolicyName(ruleType), admType, ruleType)
	value, err := json.Marshal(crhs)
	if err != nil {
		return err
	}
	txn.Put(key, value)
	return nil
}

func (m clusterHelper) DeleteAdmissionRuleTxn(txn *cluster.ClusterTransact, admType, ruleType string, id uint32) {
	key := share.CLUSAdmissionRuleKey(getAdmCtrlPolicyName(ruleType), admType, ruleType, id)
	txn.Delete(key)
}

// ------
func (m clusterHelper) GetCrdSecurityRuleRecord(crdKind, crdName string) *share.CLUSCrdSecurityRule {
	key := share.CLUSCrdKey(crdKind, crdName)
	value, _, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if len(value) > 0 {
		var secRule share.CLUSCrdSecurityRule
		if err := nvJsonUnmarshal(key, value, &secRule); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		if secRule.Rules == nil {
			secRule.Rules = make(map[string]uint32)
		}
		return &secRule
	}
	return nil
}

func (m clusterHelper) PutCrdSecurityRuleRecord(crdKind, crdName string, rule *share.CLUSCrdSecurityRule) error {
	key := share.CLUSCrdKey(crdKind, crdName)
	rule.UpdatedAt = time.Now().UTC()
	value, err := json.Marshal(rule)
	if err != nil {
		return err
	}
	return m.putSizeAware(nil, key, value, false)
}

func (m clusterHelper) DeleteCrdSecurityRuleRecord(crdKind, crdName string) error {
	key := share.CLUSCrdKey(crdKind, crdName)
	return cluster.Delete(key)
}

func (m clusterHelper) GetCrdSecurityRuleRecordList(crdKind string) map[string]*share.CLUSCrdSecurityRule {
	records := make(map[string]*share.CLUSCrdSecurityRule, 0)
	key := fmt.Sprintf("%s%s/", share.CLUSConfigCrdStore, crdKind)
	if kvPairs, err := cluster.List(key); err == nil {
		records = make(map[string]*share.CLUSCrdSecurityRule, len(kvPairs))
		for _, kv := range kvPairs {
			if kv != nil {
				// kv.ModifyIndex is the rev returned from cluster.GetRev()
				var secRule share.CLUSCrdSecurityRule
				if err := nvJsonUnmarshal(kv.Key, kv.Value, &secRule); err != nil {
					log.WithError(err).Warn("failed to unmarshal cluster value")
				}
				records[secRule.Name] = &secRule
			}
		}
	}

	return records
}

// Mult-clusters (Federation)
func (m clusterHelper) GetFedMembership() *share.CLUSFedMembership {
	key := share.CLUSFedKey(share.CLUSFedMembershipSubKey)
	value, _, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		s := share.CLUSFedMembership{}
		if err := dec.Unmarshal(value, &s); err != nil {
			log.WithFields(log.Fields{"err": err, "key": key}).Error("dec.Unmarshal")
		}
		return &s
	}

	return nil
}

func (m clusterHelper) PutFedMembership(s *share.CLUSFedMembership) error {
	key := share.CLUSFedKey(share.CLUSFedMembershipSubKey)
	value, err := enc.Marshal(s)
	if err != nil {
		return fmt.Errorf("failed to marshal fed membership: %w", err)
	}
	if err := cluster.Put(key, value); err != nil {
		log.WithFields(log.Fields{"error": err}).Error("")
		return err
	}
	return nil
}

func (m clusterHelper) GetFedJointClusterList() *share.CLUSFedJoinedClusterList {
	key := share.CLUSFedKey(share.CLUSFedClustersListSubKey)
	value, _, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		clusters := share.CLUSFedJoinedClusterList{}
		if err := nvJsonUnmarshal(key, value, &clusters); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return &clusters
	}

	return nil
}

func (m clusterHelper) PutFedJointClusterList(list *share.CLUSFedJoinedClusterList) error {
	key := share.CLUSFedKey(share.CLUSFedClustersListSubKey)
	value, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if err := cluster.Put(key, value); err != nil {
		log.WithFields(log.Fields{"error": err}).Error("")
		return err
	}
	return nil
}

func (m clusterHelper) PutFedJointClusterStatus(id string, status *share.CLUSFedClusterStatus) error {
	value, err := json.Marshal(status)
	if err != nil {
		return err
	}
	key := share.CLUSFedJointClusterStatusKey(id)
	if err := cluster.Put(key, value); err != nil {
		log.WithFields(log.Fields{"error": err}).Error("")
		return err
	}
	return nil
}

func (m clusterHelper) DeleteFedJointClusterStatus(id string) error {
	if id != "" {
		key := share.CLUSFedJointClusterStatusKey(id)
		return cluster.Delete(key)
	}
	return nil
}

func (m clusterHelper) GetFedJointCluster(id string) *share.CLUSFedJointClusterInfo {
	key := share.CLUSFedJointClusterKey(id)
	value, _, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		cluster := share.CLUSFedJointClusterInfo{}
		if err := dec.Unmarshal(value, &cluster); err != nil {
			log.WithFields(log.Fields{"err": err, "key": key}).Error("dec.Unmarshal")
		}
		return &cluster
	}

	return nil
}

func (m clusterHelper) PutFedJointCluster(jointCluster *share.CLUSFedJointClusterInfo) error {
	value, err := enc.Marshal(jointCluster)
	if err != nil {
		return fmt.Errorf("failed to marshal joint cluster: %w", err)
	}
	key := share.CLUSFedJointClusterKey(jointCluster.ID)
	if err := cluster.Put(key, value); err != nil {
		log.WithFields(log.Fields{"error": err}).Error("")
		return err
	}
	return nil
}

func (m clusterHelper) DeleteFedJointCluster(id string) error {
	key := share.CLUSFedJointClusterStatusKey(id)
	if err := cluster.Delete(key); err != nil {
		log.WithError(err).Warn("Failed to delete fed joint cluster status key")
	}
	key = share.CLUSFedJointClusterKey(id)
	return cluster.Delete(key)
}

func (m clusterHelper) GetFedRulesRevisionRev() (*share.CLUSFedRulesRevision, uint64) {
	key := share.CLUSFedKey(share.CLUSFedRulesRevisionSubKey)
	value, rev, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		revisions := share.CLUSFedRulesRevision{}
		if err := nvJsonUnmarshal(key, value, &revisions); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return &revisions, rev
	}

	return nil, 0
}

func (m clusterHelper) UpdateFedRulesRevision(ruleTypes []string) bool {
	var err error
	var value []byte
	retry := 0
	key := share.CLUSFedKey(share.CLUSFedRulesRevisionSubKey)
	for retry < 3 {
		data, rev := m.GetFedRulesRevisionRev()
		if ruleTypes == nil || data == nil || len(data.Revisions) == 0 {
			emptyFedRev := share.CLUSEmptyFedRulesRevision()
			if data == nil {
				data = emptyFedRev
			} else {
				data.Revisions = emptyFedRev.Revisions
			}
		}
		for _, ruleType := range ruleTypes {
			if fedRev, ok := data.Revisions[ruleType]; ok {
				data.Revisions[ruleType] = fedRev + 1
			} else {
				data.Revisions[ruleType] = 1
			}
		}

		value, err = json.Marshal(data)
		if err != nil {
			log.WithError(err).Warn("failed to marshal fed rules revision data")
			break
		}
		if err = cluster.PutRev(key, value, rev); err == nil {
			break
		}
		retry++
	}
	if retry >= 3 {
		log.WithFields(log.Fields{"ruleTypes": ruleTypes, "error": err}).Error("")
	}

	return retry < 3
}

// called by joint cluster
func (m clusterHelper) PutFedRulesRevision(txn *cluster.ClusterTransact, revisions *share.CLUSFedRulesRevision) error {
	var value []byte
	var err error
	key := share.CLUSFedKey(share.CLUSFedRulesRevisionSubKey)
	value, err = json.Marshal(revisions)
	if err != nil {
		return err
	}
	if txn != nil {
		txn.Put(key, value)
	} else {
		if err := cluster.Put(key, value); err != nil {
			log.WithFields(log.Fields{"error": err}).Error("")
			return err
		}
	}
	return nil
}

func (m clusterHelper) FedTriggerInstantPingPoll(cmd, fullPolling uint32) {
	p := share.CLUSFedDoPingPoll{Cmd: cmd, FullPolling: fullPolling, Now: time.Now().Unix()}
	key := share.CLUSFedKey(share.CLUSFedToPingPollSubKey)
	value, err := json.Marshal(&p)
	if err != nil {
		log.WithError(err).Warn("failed to marshal ping poll payload")
		return
	}
	if err := cluster.Put(key, value); err != nil {
		log.WithError(err).Warn("Failed to trigger instant ping poll")
	}
}

func (m clusterHelper) ConfigFedRole(userName, role string, acc *access.AccessControl) error {
	// Check if user already exists
	user, rev, err := m.GetUserRev(userName, acc)
	if err != nil && !errors.Is(err, common.ErrObjectNotFound) {
		return fmt.Errorf("failed to get user %q for fed role config: %w", userName, err)
	}
	if user != nil {
		user.Role = role
		if err = m.PutUserRev(user, rev); err != nil {
			log.WithFields(log.Fields{"error": err, "user": userName, "role": role}).Error("Config fed role failed")
			return err
		}
	}

	return nil
}

func (m clusterHelper) GetFedSettings() share.CLUSFedSettings {
	var cfg share.CLUSFedSettings
	key := share.CLUSFedKey(share.CLUSFedSettingsSubKey)
	value, _, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		if err := nvJsonUnmarshal(key, value, &cfg); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
	}
	return cfg
}

func (m clusterHelper) PutFedSettings(txn *cluster.ClusterTransact, cfg share.CLUSFedSettings) error {
	var err error
	var value []byte
	key := share.CLUSFedKey(share.CLUSFedSettingsSubKey)
	value, err = json.Marshal(cfg)
	if err != nil {
		return err
	}
	if txn != nil {
		txn.Put(key, value)
	} else {
		err = cluster.Put(key, value)
	}
	return err
}

// dlp sensor
func (m clusterHelper) GetDlpSensor(sensor string) *share.CLUSDlpSensor {
	key := share.CLUSDlpRuleConfigKey(sensor)
	value, _, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		var dr share.CLUSDlpSensor
		if err := nvJsonUnmarshal(key, value, &dr); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return &dr
	}
	return nil
}

func (m clusterHelper) GetAllDlpSensors() []*share.CLUSDlpSensor {
	keys, err := cluster.GetStoreKeys(share.CLUSConfigDlpRuleStore)
	if err != nil {
		log.WithError(err).Warn("failed to get DLP sensor store keys")
	}
	sensors := make([]*share.CLUSDlpSensor, 0, len(keys))
	for _, key := range keys {
		value, _, err := m.get(key)
		if err != nil {
			log.WithError(err).Warn("failed to get cluster value")
		}
		if value != nil {
			var sensor share.CLUSDlpSensor
			if err := nvJsonUnmarshal(key, value, &sensor); err != nil {
				log.WithError(err).Warn("failed to unmarshal cluster value")
			}
			sensors = append(sensors, &sensor)
		}
	}

	return sensors
}

func (m clusterHelper) PutDlpSensor(sensor *share.CLUSDlpSensor, create bool) error {
	key := share.CLUSDlpRuleConfigKey(sensor.Name)
	value, err := json.Marshal(sensor)
	if err != nil {
		return fmt.Errorf("failed to marshal DLP sensor: %w", err)
	}
	if create {
		return cluster.PutIfNotExist(key, value, false)
	} else {
		return cluster.Put(key, value)
	}
}

func (m clusterHelper) PutDlpSensorTxn(txn *cluster.ClusterTransact, sensor *share.CLUSDlpSensor) error {
	key := share.CLUSDlpRuleConfigKey(sensor.Name)
	value, err := json.Marshal(sensor)
	if err != nil {
		return err
	}
	txn.Put(key, value)
	return nil
}

func (m clusterHelper) DeleteDlpSensor(sensor string) error {
	key := share.CLUSDlpRuleConfigKey(sensor)
	return cluster.Delete(key)
}

func (m clusterHelper) DeleteDlpSensorTxn(txn *cluster.ClusterTransact, name string) {
	key := share.CLUSDlpRuleConfigKey(name)
	txn.Delete(key)
}

func (m clusterHelper) GetDlpGroup(group string) *share.CLUSDlpGroup {
	key := share.CLUSDlpGroupConfigKey(group)
	value, _, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		var dlpgroup share.CLUSDlpGroup
		if err := nvJsonUnmarshal(key, value, &dlpgroup); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return &dlpgroup
	}
	return nil
}

func (m clusterHelper) GetAllDlpGroups() []*share.CLUSDlpGroup {
	keys, err := cluster.GetStoreKeys(share.CLUSConfigDlpGroupStore)
	if err != nil {
		log.WithError(err).Warn("failed to get DLP group store keys")
	}
	dlpgrps := make([]*share.CLUSDlpGroup, 0, len(keys))
	for _, key := range keys {
		value, _, err := m.get(key)
		if err != nil {
			log.WithError(err).Warn("failed to get DLP group")
		}
		if value != nil {
			var dlpgrp share.CLUSDlpGroup
			if err := nvJsonUnmarshal(key, value, &dlpgrp); err != nil {
				log.WithError(err).Warn("failed to unmarshal")
				continue
			}
			dlpgrps = append(dlpgrps, &dlpgrp)
		}
	}

	return dlpgrps
}

func (m clusterHelper) PutDlpGroup(group *share.CLUSDlpGroup, create bool) error {
	key := share.CLUSDlpGroupConfigKey(group.Name)
	value, err := json.Marshal(group)
	if err != nil {
		return err
	}

	if create {
		return cluster.PutIfNotExist(key, value, false)
	} else {
		return cluster.Put(key, value)
	}
}

func (m clusterHelper) PutDlpGroupTxn(txn *cluster.ClusterTransact, group *share.CLUSDlpGroup) error {
	key := share.CLUSDlpGroupConfigKey(group.Name)
	value, err := json.Marshal(group)
	if err != nil {
		return err
	}
	txn.Put(key, value)
	return nil
}

func (m clusterHelper) DeleteDlpGroup(txn *cluster.ClusterTransact, group string) error {
	key := share.CLUSDlpGroupConfigKey(group)
	if txn == nil {
		return cluster.Delete(key)
	} else {
		txn.Delete(key)
		return nil
	}
}

// waf sensor
func (m clusterHelper) GetWafSensor(sensor string) *share.CLUSWafSensor {
	key := share.CLUSWafRuleConfigKey(sensor)
	value, _, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		var dr share.CLUSWafSensor
		if err := nvJsonUnmarshal(key, value, &dr); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return &dr
	}
	return nil
}

func (m clusterHelper) GetAllWafSensors() []*share.CLUSWafSensor {
	keys, err := cluster.GetStoreKeys(share.CLUSConfigWafRuleStore)
	if err != nil {
		log.WithError(err).Warn("failed to get WAF sensor store keys")
	}
	sensors := make([]*share.CLUSWafSensor, 0, len(keys))
	for _, key := range keys {
		value, _, err := m.get(key)
		if err != nil {
			log.WithError(err).Warn("failed to get WAF sensor")
		}
		if value != nil {
			var sensor share.CLUSWafSensor
			if err := nvJsonUnmarshal(key, value, &sensor); err != nil {
				log.WithError(err).Warn("failed to unmarshal")
				continue
			}
			sensors = append(sensors, &sensor)
		}
	}

	return sensors
}

func (m clusterHelper) PutWafSensor(sensor *share.CLUSWafSensor, create bool) error {
	key := share.CLUSWafRuleConfigKey(sensor.Name)
	value, err := json.Marshal(sensor)
	if err != nil {
		return err
	}
	if create {
		return cluster.PutIfNotExist(key, value, false)
	} else {
		return cluster.Put(key, value)
	}
}

func (m clusterHelper) PutWafSensorTxn(txn *cluster.ClusterTransact, sensor *share.CLUSWafSensor) error {
	key := share.CLUSWafRuleConfigKey(sensor.Name)
	value, err := json.Marshal(sensor)
	if err != nil {
		return err
	}
	txn.Put(key, value)
	return nil
}

func (m clusterHelper) DeleteWafSensor(name string) error {
	key := share.CLUSWafRuleConfigKey(name)
	return cluster.Delete(key)
}

func (m clusterHelper) DeleteWafSensorTxn(txn *cluster.ClusterTransact, name string) {
	key := share.CLUSWafRuleConfigKey(name)
	txn.Delete(key)
}

func (m clusterHelper) GetWafGroup(group string) *share.CLUSWafGroup {
	key := share.CLUSWafGroupConfigKey(group)
	value, _, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		var wafgroup share.CLUSWafGroup
		if err := nvJsonUnmarshal(key, value, &wafgroup); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return &wafgroup
	}
	return nil
}

func (m clusterHelper) GetAllWafGroups() []*share.CLUSWafGroup {
	keys, err := cluster.GetStoreKeys(share.CLUSConfigWafGroupStore)
	if err != nil {
		log.WithError(err).Warn("failed to get WAF group store keys")
	}
	wafgrps := make([]*share.CLUSWafGroup, 0, len(keys))
	for _, key := range keys {
		value, _, err := m.get(key)
		if err != nil {
			log.WithError(err).Warn("failed to get WAF group")
		}
		if value != nil {
			var wafgrp share.CLUSWafGroup
			if err := nvJsonUnmarshal(key, value, &wafgrp); err != nil {
				log.WithError(err).Warn("failed to unmarshal")
				continue
			}
			wafgrps = append(wafgrps, &wafgrp)
		}
	}

	return wafgrps
}

func (m clusterHelper) PutWafGroup(group *share.CLUSWafGroup, create bool) error {
	key := share.CLUSWafGroupConfigKey(group.Name)
	value, err := json.Marshal(group)
	if err != nil {
		return fmt.Errorf("failed to marshal WAF group: %w", err)
	}
	if create {
		return cluster.PutIfNotExist(key, value, false)
	} else {
		return cluster.Put(key, value)
	}
}

func (m clusterHelper) PutWafGroupTxn(txn *cluster.ClusterTransact, group *share.CLUSWafGroup) error {
	key := share.CLUSWafGroupConfigKey(group.Name)
	value, err := json.Marshal(group)
	if err != nil {
		return err
	}
	txn.Put(key, value)
	return nil
}

func (m clusterHelper) DeleteWafGroup(txn *cluster.ClusterTransact, group string) error {
	key := share.CLUSWafGroupConfigKey(group)
	if txn == nil {
		return cluster.Delete(key)
	} else {
		txn.Delete(key)
		return nil
	}
}

func (m clusterHelper) GetCustomCheckConfig(group string) (*share.CLUSCustomCheckGroup, uint64) {
	var conf share.CLUSCustomCheckGroup
	key := share.CLUSCustomCheckConfigKey(group)
	value, rev, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		if err := nvJsonUnmarshal(key, value, &conf); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return &conf, rev
	} else {
		return nil, 0
	}
}

func (m clusterHelper) GetAllCustomCheckConfig() map[string]*share.CLUSCustomCheckGroup {
	scripts := make(map[string]*share.CLUSCustomCheckGroup)
	store := share.CLUSConfigScriptStore
	keys, err := cluster.GetStoreKeys(store)
	if err != nil {
		log.WithError(err).Debug("failed to get custom check config keys from cluster")
	}
	for _, key := range keys {
		group := share.CLUSKeyNthToken(key, 3)
		value, _, err := m.get(key)
		if err != nil {
			log.WithError(err).Warn("failed to get cluster value")
		}
		if value != nil {
			var conf share.CLUSCustomCheckGroup
			if err := nvJsonUnmarshal(key, value, &conf); err != nil {
				log.WithError(err).Warn("failed to unmarshal cluster value")
			}
			scripts[group] = &conf
		}
	}
	return scripts
}

func (m clusterHelper) PutCustomCheckConfig(group string, conf *share.CLUSCustomCheckGroup, rev uint64) error {
	key := share.CLUSCustomCheckConfigKey(group)
	value, err := json.Marshal(conf)
	if err != nil {
		return err
	}
	if err := m.DuplicateNetworkKey(key, value); err != nil {
		return err
	}
	return cluster.Put(key, value)
}

func (m clusterHelper) DeleteCustomCheckConfig(txn *cluster.ClusterTransact, group string) error {
	key1 := share.CLUSCustomCheckConfigKey(group)
	key2 := share.CLUSCustomCheckNetworkKey(group)
	if txn == nil {
		if err := cluster.Delete(key1); err != nil {
			log.WithError(err).Warn("Failed to delete custom check config key")
		}
		return cluster.Delete(key2)
	} else {
		txn.Delete(key1)
		txn.Delete(key2)
		return nil
	}
}

func (m clusterHelper) GetCrdRecord(name string) *share.CLUSCrdRecord {
	var records share.CLUSCrdRecord
	key := share.CLUSCrdQueueKey(name)
	value, _, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		if err := nvJsonUnmarshal(key, value, &records); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return &records
	}
	return nil
}

func (m clusterHelper) PutCrdRecord(record *share.CLUSCrdRecord, name string) error {
	key := share.CLUSCrdQueueKey(name)
	value, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return m.putSizeAware(nil, key, value, false)
}

func (m clusterHelper) DeleteCrdRecord(name string) error {
	key := share.CLUSCrdQueueKey(name)
	return cluster.Delete(key)
}

func (m clusterHelper) GetCrdEventQueue() *share.CLUSCrdEventRecord {
	key := share.CLUSCrdProcStore
	value, _, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		var records share.CLUSCrdEventRecord
		if err := nvJsonUnmarshal(key, value, &records); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return &records
	}
	return nil
}

func (m clusterHelper) PutCrdEventQueue(record *share.CLUSCrdEventRecord) error {
	txn := cluster.Transact()

	key := share.CLUSCrdProcStore
	value, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if err := m.putSizeAware(txn, key, value, false); err != nil {
		txn.Close()
		return err
	}

	queueInfo := share.CLUSCrdEventQueueInfo{Count: len(record.CrdEventRecord)}
	key = share.CLUSCrdContentCountKey()
	value, err = json.Marshal(&queueInfo)
	if err != nil {
		return err
	}
	txn.Put(key, value)

	_, err = txn.Apply()
	txn.Close()

	return err
}

func (m clusterHelper) GetCrdEventQueueCount() int {
	key := share.CLUSCrdContentCountKey()
	value, err := cluster.Get(key)
	if err != nil && !errors.Is(err, cluster.ErrKeyNotFound) {
		log.WithError(err).Warn("Failed to get CRD event queue count")
	}
	if value != nil {
		var queueInfo share.CLUSCrdEventQueueInfo
		if err := nvJsonUnmarshal(key, value, &queueInfo); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return queueInfo.Count
	}
	return 0
}

func (m clusterHelper) DeleteAwsProjectCfg(projectName string) error {
	key := share.CLUSCloudCfgKey(share.CloudAws, projectName)
	return cluster.Delete(key)
}

func (m clusterHelper) GetAwsProjectCfg(projectName string, acc *access.AccessControl) (*share.CLUSAwsProjectCfg, error) {
	key := share.CLUSCloudCfgKey(share.CloudAws, projectName)
	value, _, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		var state share.CLUSAwsProjectCfg
		if err := nvJsonUnmarshal(key, value, &state); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		if acc != nil && !acc.Authorize(&state, nil) {
			return nil, common.ErrObjectAccessDenied
		}
		return &state, nil
	}
	return nil, common.ErrObjectNotFound
}

func (m clusterHelper) PutAwsProjectCfg(projectName string, record *share.CLUSAwsProjectCfg) error {
	key := share.CLUSCloudCfgKey(share.CloudAws, projectName)
	value, err := enc.Marshal(record)
	if err != nil {
		return fmt.Errorf("failed to marshal project config: %w", err)
	}
	return cluster.Put(key, value)
}

func (m clusterHelper) GetAwsCloudResource(projectName string) (*share.CLUSAwsResource, error) {
	key := share.CLUSCloudKey(share.CloudAws, projectName)
	value, _, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		var state share.CLUSAwsResource
		if err := nvJsonUnmarshal(key, value, &state); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return &state, nil
	}
	return nil, common.ErrObjectNotFound
}

func (m clusterHelper) PutAwsCloudResource(project *share.CLUSAwsResource) error {
	key := share.CLUSCloudKey(share.CloudAws, project.ProjectName)
	value, err := enc.Marshal(project)
	if err != nil {
		return fmt.Errorf("failed to marshal cloud resource: %w", err)
	}
	return cluster.Put(key, value)
}

func (m clusterHelper) DeleteAwsCloudResource(projectName string) error {
	return cluster.Delete(share.CLUSCloudKey(share.CloudAws, projectName))
}
func (m clusterHelper) GetAwsLambda(project, region, funcName string) *share.CLUSAwsFuncScanOutputList {
	key := share.CLUSCloudFuncKey(share.CloudAws, project, region, funcName)
	value, _, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		var state share.CLUSAwsFuncScanOutputList
		if err := nvJsonUnmarshal(key, value, &state); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return &state
	}
	return nil
}

func (m clusterHelper) PutAwsLambda(project, region, funcName string, output *share.CLUSAwsFuncScanOutputList) error {
	key := share.CLUSCloudFuncKey(share.CloudAws, project, region, funcName)
	value, err := json.Marshal(output)
	if err != nil {
		return err
	}
	return cluster.Put(key, value)
}

func (m clusterHelper) DeleteAwsLambda(project, region, funcName string) error {
	return cluster.Delete(share.CLUSCloudFuncKey(share.CloudAws, project, region, funcName))
}

// custom roles
func (m clusterHelper) GetAllCustomRoles(acc *access.AccessControl) map[string]*share.CLUSUserRole {
	keys, err := cluster.GetStoreKeys(share.CLUSConfigUserRoleStore)
	if err != nil {
		log.WithError(err).Warn("failed to get custom role keys from cluster")
	}
	roles := make(map[string]*share.CLUSUserRole, len(keys))
	for _, key := range keys {
		value, _, err := m.get(key)
		if err != nil {
			log.WithError(err).Warn("failed to get cluster value")
		}
		if value != nil {
			var role share.CLUSUserRole
			if err := nvJsonUnmarshal(key, value, &role); err != nil {
				log.WithError(err).Warn("failed to unmarshal cluster value")
			}
			if acc.Authorize(&role, nil) {
				roles[role.Name] = &role
			}
		}
	}

	return roles
}

func (m clusterHelper) GetCustomRoleRev(name string, acc *access.AccessControl) (*share.CLUSUserRole, uint64, error) {
	key := share.CLUSUserRoleKey(name)
	value, rev, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		var role share.CLUSUserRole
		if err := nvJsonUnmarshal(key, value, &role); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}

		if !acc.Authorize(&role, nil) {
			return nil, 0, common.ErrObjectAccessDenied
		}

		return &role, rev, nil
	}
	return nil, 0, common.ErrObjectNotFound
}

func (m clusterHelper) PutCustomRoleRev(role *share.CLUSUserRole, rev uint64, acc *access.AccessControl) error {
	if !acc.Authorize(role, nil) {
		return common.ErrObjectAccessDenied
	}
	if role.Reserved {
		return fmt.Errorf("Failed to write to read-only role")
	}
	key := share.CLUSUserRoleKey(role.Name)
	value, err := json.Marshal(role)
	if err != nil {
		return err
	}
	return cluster.PutRev(key, value, rev)
}

func (m clusterHelper) CreateCustomRole(role *share.CLUSUserRole, acc *access.AccessControl) error {
	if !acc.Authorize(role, nil) {
		return common.ErrObjectAccessDenied
	}
	key := share.CLUSUserRoleKey(role.Name)
	value, err := json.Marshal(role)
	if err != nil {
		return err
	}
	return cluster.PutIfNotExist(key, value, false)
}

func (m clusterHelper) DeleteCustomRole(name string) error {
	key := share.CLUSUserRoleKey(name)
	return cluster.Delete(key)
}

func (m clusterHelper) SetCacheMockCallback(keyStore string, mockFunc MockKvConfigUpdateFunc) {}

func objCfgStore2networkStore(key string) string {
	switch share.CLUSConfigKey2Config(key) {
	case share.CFGEndpointFileMonitor:
		return share.CLUSFileMonitorNetworkKey(share.CLUSKeyLastToken(key))
	case share.CFGEndpointFileAccessRule:
		return share.CLUSFileAccessRuleNetworkKey(share.CLUSKeyLastToken(key))
	case share.CFGEndpointGroup:
		return share.CLUSGroupNetworkKey(share.CLUSKeyLastToken(key))
	case share.CFGEndpointScript:
		return share.CLUSCustomCheckNetworkKey(share.CLUSKeyLastToken(key))
	case share.CFGEndpointProcessProfile:
		return share.CLUSProfileKey(share.CLUSKeyLastToken(key))
	}
	return ""
}

func (m clusterHelper) duplicateProfileKey(key string, value []byte, txn *cluster.ClusterTransact, bPutIfNotExist bool) error {
	if !strings.HasPrefix(key, share.CLUSConfigStore) {
		return nil
	}

	// object/config/endpoint/name to profiles/
	if profileKey := objCfgStore2networkStore(key); profileKey != "" {
		group := share.CLUSKeyLastToken(profileKey)
		if !utils.HasGroupProfiles(group) {
			// skip non-profile groups, like "nv.ip.xxx"
			return nil
		}
		return dispatcher.PutProfile(group, profileKey, utils.GzipBytes(value), txn, bPutIfNotExist)
	}
	return nil
}

func (m clusterHelper) DuplicateNetworkKey(key string, value []byte) error {
	return m.duplicateProfileKey(key, value, nil, false)
}

func (m clusterHelper) DuplicateNetworkKeyIfNotExist(key string, value []byte) error {
	return m.duplicateProfileKey(key, value, nil, true)
}

func (m clusterHelper) DuplicateNetworkKeyTxn(txn *cluster.ClusterTransact, key string, value []byte) error {
	return m.duplicateProfileKey(key, value, txn, false)
}

// only restore the common profiles
func (m clusterHelper) RestoreNetworkKeys() {
	keys, err := cluster.GetStoreKeys(share.CLUSConfigStore)
	if err != nil {
		log.WithError(err).Warn("failed to get network config keys from cluster")
	}
	for _, key := range keys {
		if profileKey := objCfgStore2networkStore(key); profileKey != "" {
			if utils.IsGroupNodes(share.CLUSKeyLastToken(profileKey)) {
				// restore keys only under the common profiles
				value, _, err := m.get(key)
				if err != nil {
					log.WithError(err).Warn("failed to get cluster value")
				}
				if value != nil {
					profile := fmt.Sprintf("%s%s", share.CLUSNodeCommonStoreKey, profileKey)
					// log.WithFields(log.Fields{"from": key, "to": profile}).Debug("DPT: profile")
					if err := cluster.PutQuiet(profile, utils.GzipBytes(value)); err != nil {
						log.WithError(err).Warn("Failed to restore network profile key")
					}
				}
			}
		}
	}
}

func (m clusterHelper) DuplicateNetworkSystemKeyTxn(txn *cluster.ClusterTransact, key string, value []byte) error {
	//restore/import need to duplicate network/system key/value
	//so that xff status is correctly pushed to dp
	if key == share.CLUSConfigSystemKey {
		if txn != nil {
			txn.PutQuiet(share.NetworkSystemKey, value)
		} else {
			return cluster.PutQuiet(share.NetworkSystemKey, value)
		}
	}
	return nil
}

// password profile
func (m clusterHelper) GetAllPwdProfiles(acc *access.AccessControl) map[string]*share.CLUSPwdProfile {
	if !acc.Authorize(&share.CLUSPwdProfile{}, nil) {
		return make(map[string]*share.CLUSPwdProfile)
	}

	keys, err := cluster.GetStoreKeys(share.CLUSConfigPwdProfileStore)
	if err != nil {
		log.WithError(err).Warn("failed to get pwd profile store keys")
	}
	profiles := make(map[string]*share.CLUSPwdProfile, len(keys))
	for _, key := range keys {
		value, _, err := m.get(key)
		if err != nil {
			log.WithError(err).Warn("failed to get cluster value")
		}
		if value != nil {
			var profile share.CLUSPwdProfile
			if err := nvJsonUnmarshal(key, value, &profile); err != nil {
				log.WithError(err).Warn("failed to unmarshal cluster value")
			}
			profiles[profile.Name] = &profile
		}
	}

	return profiles
}

func (m clusterHelper) GetPwdProfileRev(name string, acc *access.AccessControl) (*share.CLUSPwdProfile, uint64, error) {
	key := share.CLUSPwdProfileKey(name)
	value, rev, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		var profile share.CLUSPwdProfile
		if err := nvJsonUnmarshal(key, value, &profile); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}

		if !acc.Authorize(&profile, nil) {
			return nil, 0, common.ErrObjectAccessDenied
		}

		return &profile, rev, nil
	}
	return nil, 0, common.ErrObjectNotFound
}

func (m clusterHelper) PutPwdProfileRev(profile *share.CLUSPwdProfile, rev uint64) error {
	key := share.CLUSPwdProfileKey(profile.Name)
	value, err := json.Marshal(profile)
	if err != nil {
		return err
	}
	if rev == 0 {
		return cluster.Put(key, value)
	} else {
		return cluster.PutRev(key, value, rev)
	}
}

func (m clusterHelper) DeletePwdProfile(name string) error {
	key := share.CLUSPwdProfileKey(name)
	return cluster.Delete(key)
}

func (m clusterHelper) GetActivePwdProfileName() string {
	value, _, err := m.get(share.CLUSConfigPwdProfileStore)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		var cfg share.CLUSActivePwdProfileConfig
		if err := nvJsonUnmarshal(share.CLUSConfigPwdProfileStore, value, &cfg); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return cfg.Name
	}
	return share.CLUSDefPwdProfileName
}

func (m clusterHelper) PutActivePwdProfileName(name string) error {
	cfg := share.CLUSActivePwdProfileConfig{Name: name}
	value, err := json.Marshal(&cfg)
	if err != nil {
		return err
	}
	return cluster.Put(share.CLUSConfigPwdProfileStore, value)
}

// import task
func (m clusterHelper) GetImportTask() (share.CLUSImportTask, error) {
	key := share.CLUSImportOpKey(share.CLUSImportStatusSubKey)
	var importTask share.CLUSImportTask
	value, _, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		if err := nvJsonUnmarshal(key, value, &importTask); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		return importTask, nil
	}
	return share.CLUSImportTask{}, common.ErrObjectNotFound
}

func (m clusterHelper) PutImportTask(importTask *share.CLUSImportTask) error {
	importTask.LastUpdateTime = time.Now().UTC()
	key := share.CLUSImportOpKey(share.CLUSImportStatusSubKey)
	value, err := json.Marshal(importTask)
	if err != nil {
		return err
	}
	return cluster.Put(key, value)
}

func (m clusterHelper) GetApikeyRev(name string, acc *access.AccessControl) (*share.CLUSApikey, uint64, error) {
	key := share.CLUSApikeyKey(url.QueryEscape(name))
	value, rev, err := m.get(key)
	if err != nil {
		log.WithError(err).Warn("failed to get cluster value")
	}
	if value != nil {
		var apikey share.CLUSApikey
		if err := nvJsonUnmarshal(key, value, &apikey); err != nil {
			log.WithError(err).Warn("failed to unmarshal cluster value")
		}
		if !acc.Authorize(&apikey, nil) {
			return nil, 0, common.ErrObjectAccessDenied
		}
		return &apikey, rev, nil
	}
	return nil, 0, common.ErrObjectNotFound
}

func (m clusterHelper) CreateApikey(apikey *share.CLUSApikey, create bool) error {
	key := share.CLUSApikeyKey(url.QueryEscape(apikey.Name))
	value, err := json.Marshal(apikey)
	if err != nil {
		return err
	}
	// secret_key is already hashed
	if create {
		return cluster.PutIfNotExist(key, value, false)
	} else {
		return cluster.Put(key, value)
	}
}

// caller needs to decide whether to authorize accessing each returned apikey object
func (m clusterHelper) GetAllApikeysNoAuth() map[string]*share.CLUSApikey {
	apikeys := make(map[string]*share.CLUSApikey)
	keys, err := cluster.GetStoreKeys(share.CLUSConfigApikeyStore)
	if err != nil {
		log.WithError(err).Warn("failed to get apikey store keys")
	}
	for _, key := range keys {
		value, _, err := m.get(key)
		if err != nil {
			log.WithError(err).Warn("failed to get cluster value")
		}
		if value != nil {
			var apikey share.CLUSApikey
			if err := nvJsonUnmarshal(key, value, &apikey); err != nil {
				log.WithError(err).Warn("failed to unmarshal cluster value")
			}
			apikeys[apikey.Name] = &apikey
		}
	}
	return apikeys
}

func (m clusterHelper) DeleteApikey(name string) error {
	key := share.CLUSApikeyKey(url.QueryEscape(name))
	return cluster.Delete(key)
}

// sigstore
func (m clusterHelper) CreateSigstoreRootOfTrust(rootOfTrust *share.CLUSSigstoreRootOfTrust, txn *cluster.ClusterTransact) error {
	rootKey := share.CLUSSigstoreRootOfTrustKey(rootOfTrust.Name)

	exists, err := cluster.Exist(rootKey)
	if err != nil {
		return err
	}
	if exists {
		return common.ErrObjectExists
	}

	value, err := json.Marshal(rootOfTrust)
	if err != nil {
		return err
	}

	if txn != nil {
		txn.Put(rootKey, value)
	} else {
		return cluster.Put(rootKey, value)
	}

	return nil
}

func (m clusterHelper) UpdateSigstoreRootOfTrust(rootOfTrust *share.CLUSSigstoreRootOfTrust, txn *cluster.ClusterTransact, rev *uint64) error {
	rootKey := share.CLUSSigstoreRootOfTrustKey(rootOfTrust.Name)

	exists, err := cluster.Exist(rootKey)
	if err != nil {
		return err
	}
	if !exists {
		return common.ErrObjectNotFound
	}

	value, err := json.Marshal(rootOfTrust)
	if err != nil {
		return err
	}

	if txn != nil {
		if rev != nil {
			txn.PutRev(rootKey, value, *rev)
		} else {
			txn.Put(rootKey, value)
		}
	} else {
		if rev != nil {
			return cluster.PutRev(rootKey, value, *rev)
		} else {
			return cluster.Put(rootKey, value)
		}
	}

	return nil
}

func (m clusterHelper) GetSigstoreRootOfTrust(rootName string) (*share.CLUSSigstoreRootOfTrust, *uint64, error) {
	rootKey := share.CLUSSigstoreRootOfTrustKey(rootName)

	exists, err := cluster.Exist(rootKey)
	if err != nil {
		return nil, nil, err
	}
	if !exists {
		return nil, nil, common.ErrObjectNotFound
	}

	rootOfTrustData, rev, err := m.get(rootKey)
	if err != nil || rootOfTrustData == nil {
		return nil, nil, err
	}

	rootOfTrust := &share.CLUSSigstoreRootOfTrust{}
	err = json.Unmarshal(rootOfTrustData, rootOfTrust)
	if err != nil {
		return nil, nil, err
	}

	return rootOfTrust, &rev, nil
}

func (m clusterHelper) DeleteSigstoreRootOfTrust(rootName string) error {
	rootKey := share.CLUSSigstoreRootOfTrustKey(rootName)

	exists, err := cluster.Exist(rootKey)
	if err != nil {
		return err
	}
	if !exists {
		return common.ErrObjectNotFound
	}

	return cluster.DeleteTree(rootKey)
}

func (m clusterHelper) GetAllSigstoreRootsOfTrust() (rootOfTrust []*share.CLUSSigstoreRootOfTrust, err error) {
	keys, err := cluster.GetStoreKeys(share.CLUSConfigSigstoreRootsOfTrust)
	if err != nil && !errors.Is(err, cluster.ErrEmptyStore) {
		return nil, err
	}
	rootsOfTrust := []*share.CLUSSigstoreRootOfTrust{}
	for _, key := range keys {
		if ss := strings.Split(key, "/"); len(ss) != 4 {
			continue
		}
		if value, _, err := m.get(key); value != nil {
			if err != nil {
				return nil, fmt.Errorf("could not retrieve all roots of trust, error retrieving \"%s\": %s", key, err.Error())
			}
			rootOfTrust := &share.CLUSSigstoreRootOfTrust{}
			err = nvJsonUnmarshal(key, value, rootOfTrust)
			if err != nil {
				return nil, err
			}
			rootsOfTrust = append(rootsOfTrust, rootOfTrust)
		}
	}
	return rootsOfTrust, nil
}

func (m clusterHelper) CreateSigstoreVerifier(rootName string, verifier *share.CLUSSigstoreVerifier, txn *cluster.ClusterTransact) error {
	rootKey := share.CLUSSigstoreRootOfTrustKey(rootName)
	verifierKey := share.CLUSSigstoreVerifierKey(rootName, verifier.Name)

	exists, err := cluster.Exist(rootKey)
	if err != nil {
		return err
	}
	if !exists {
		return common.ErrObjectNotFound
	}

	exists, err = cluster.Exist(verifierKey)
	if err != nil {
		return err
	}
	if exists {
		return common.ErrObjectNotFound
	}

	value, err := json.Marshal(verifier)
	if err != nil {
		return err
	}

	if txn != nil {
		txn.Put(verifierKey, value)
	} else {
		return cluster.Put(verifierKey, value)
	}

	return nil
}

func (m clusterHelper) UpdateSigstoreVerifier(rootName string, verifier *share.CLUSSigstoreVerifier, txn *cluster.ClusterTransact, rev *uint64) error {
	verifierKey := share.CLUSSigstoreVerifierKey(rootName, verifier.Name)

	exists, err := cluster.Exist(verifierKey)
	if err != nil {
		return err
	}
	if !exists {
		return common.ErrObjectNotFound
	}

	value, err := json.Marshal(verifier)
	if err != nil {
		return err
	}

	if txn != nil {
		if rev != nil {
			txn.PutRev(verifierKey, value, *rev)
		} else {
			txn.Put(verifierKey, value)
		}
	} else {
		if rev != nil {
			return cluster.PutRev(verifierKey, value, *rev)
		} else {
			return cluster.Put(verifierKey, value)
		}
	}

	return nil
}

func (m clusterHelper) GetSigstoreVerifier(rootName string, verifierName string) (*share.CLUSSigstoreVerifier, *uint64, error) {
	verifierKey := share.CLUSSigstoreVerifierKey(rootName, verifierName)

	exists, err := cluster.Exist(verifierKey)
	if err != nil {
		return nil, nil, err
	}
	if !exists {
		return nil, nil, common.ErrObjectNotFound
	}

	verifierData, rev, err := m.get(verifierKey)
	if err != nil || verifierData == nil {
		return nil, nil, err
	}

	verifier := &share.CLUSSigstoreVerifier{}
	err = json.Unmarshal(verifierData, verifier)
	if err != nil {
		return nil, nil, err
	}

	return verifier, &rev, nil
}

func (m clusterHelper) DeleteSigstoreVerifier(rootName string, verifierName string) error {
	verifierKey := share.CLUSSigstoreVerifierKey(rootName, verifierName)

	exists, err := cluster.Exist(verifierKey)
	if err != nil {
		return err
	}
	if !exists {
		return common.ErrObjectNotFound
	}

	return cluster.Delete(verifierKey)
}

func (m clusterHelper) GetAllSigstoreVerifiersForRoot(rootName string) ([]*share.CLUSSigstoreVerifier, error) {
	exists, err := cluster.Exist(share.CLUSSigstoreRootOfTrustKey(rootName))
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("root \"%s\" does not exist", rootName)
	}
	keys, err := cluster.GetStoreKeys(share.CLUSSigstoreRootOfTrustKey(rootName) + "/")
	if err != nil && !errors.Is(err, cluster.ErrEmptyStore) {
		return nil, err
	}
	verifiers := []*share.CLUSSigstoreVerifier{}
	for _, key := range keys {
		if ss := strings.Split(key, "/"); len(ss) != 5 {
			continue
		}
		if value, _, err := m.get(key); value != nil {
			if err != nil {
				return nil, fmt.Errorf("could not retrieve all verifiers, error retrieving \"%s\": %s", key, err.Error())
			}
			verifier := &share.CLUSSigstoreVerifier{}
			err = nvJsonUnmarshal(key, value, verifier)
			if err != nil {
				return nil, err
			}
			verifiers = append(verifiers, verifier)
		}
	}
	return verifiers, nil
}

func (m clusterHelper) PutSigstoreTimestamp(txn *cluster.ClusterTransact, rev *uint64) error {
	timestampKey := share.CLUSSigstoreTimestampKey()
	timestamp := time.Now().Unix()

	value, err := json.Marshal(timestamp)
	if err != nil {
		return err
	}

	if txn != nil {
		if rev != nil {
			txn.PutRev(timestampKey, value, *rev)
		} else {
			txn.Put(timestampKey, value)
		}
	} else {
		if rev != nil {
			return cluster.PutRev(timestampKey, value, *rev)
		} else {
			return cluster.Put(timestampKey, value)
		}
	}

	return nil
}

func (m clusterHelper) GetSigstoreTimestamp() (string, *uint64, error) {
	timestampKey := share.CLUSSigstoreTimestampKey()

	exists, err := cluster.Exist(timestampKey)
	if err != nil {
		return "", nil, err
	}
	if !exists {
		return "", nil, common.ErrObjectNotFound
	}

	configData, rev, err := m.get(timestampKey)
	if err != nil || configData == nil {
		return "", nil, err
	}

	return string(configData), &rev, nil
}

func (m clusterHelper) CreateQuerySessionRequest(qsr *api.QuerySessionRequest) error {
	key := share.CLUSQuerySessionKey(qsr.QueryID)
	value, err := json.Marshal(qsr)
	if err != nil {
		return err
	}
	return cluster.PutIfNotExist(key, value, false)
}

func (m clusterHelper) DeleteQuerySessionRequest(queryID string) {
	key := share.CLUSQuerySessionKey(queryID)
	if err := cluster.Delete(key); err != nil {
		log.WithError(err).Warn("Failed to delete query session request")
	}
}
