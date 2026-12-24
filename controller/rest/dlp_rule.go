package rest

// #include "../../defs.h"
import "C"

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/glenn-brown/golang-pkg-pcre/src/pkg/pcre"
	"github.com/julienschmidt/httprouter"
	log "github.com/sirupsen/logrus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/neuvector/neuvector/controller/access"
	"github.com/neuvector/neuvector/controller/api"
	"github.com/neuvector/neuvector/controller/common"
	"github.com/neuvector/neuvector/controller/kv"
	"github.com/neuvector/neuvector/controller/resource"
	"github.com/neuvector/neuvector/controller/rpc"
	"github.com/neuvector/neuvector/share"
	"github.com/neuvector/neuvector/share/cluster"
	"github.com/neuvector/neuvector/share/utils"
)

func handlerDlpSensorList(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	log.WithFields(log.Fields{"URL": r.URL.String()}).Debug("")
	defer r.Body.Close()

	acc, login := getAccessControl(w, r, "")
	if acc == nil {
		return
	}

	query := restParseQuery(r)
	scope, err := checkScopeParameter(w, query, share.ScopeAll, enumScopeLocal+enumScopeFed+enumScopeAll)
	if err != nil {
		return
	}

	var resp api.RESTDlpSensorsData
	resp.Sensors = make([]*api.RESTDlpSensor, 0)
	dlpsensors := cacher.GetAllDlpSensors(scope, acc)
	// Filter
	if len(dlpsensors) <= query.start {
		restRespSuccess(w, r, &resp, acc, login, nil, "Get dlp rule list")
		return
	}

	if len(dlpsensors) > 1 && len(query.sorts) > 0 {
		// Convert struct slice to interface slice
		var data []interface{} = make([]interface{}, len(dlpsensors))
		for i, d := range dlpsensors {
			data[i] = d
		}
		// Sort
		restNewSorter(data, query.sorts).Sort()
		for i, d := range data {
			dlpsensors[i] = d.(*api.RESTDlpSensor)
		}
	} else {
		sort.Slice(dlpsensors, func(i, j int) bool { return dlpsensors[i].Name < dlpsensors[j].Name })
	}

	if query.limit == 0 {
		resp.Sensors = dlpsensors[query.start:]
	} else {
		var end int
		if query.start+query.limit > len(dlpsensors) {
			end = len(dlpsensors)
		} else {
			end = query.start + query.limit
		}
		resp.Sensors = dlpsensors[query.start:end]
	}

	//always put predefined sensor in front
	preFedSensors := make([]*api.RESTDlpSensor, 0)
	fedSensors := make([]*api.RESTDlpSensor, 0)
	preSensors := make([]*api.RESTDlpSensor, 0)
	userSensors := make([]*api.RESTDlpSensor, 0)
	for _, sen := range resp.Sensors {
		if sen.CfgType == api.CfgTypeFederal && sen.Predefine {
			preFedSensors = append(preFedSensors, sen)
		} else if sen.CfgType == api.CfgTypeFederal {
			fedSensors = append(fedSensors, sen)
		} else if sen.Predefine {
			preSensors = append(preSensors, sen)
		} else {
			userSensors = append(userSensors, sen)
		}
	}
	preFedSensors = append(preFedSensors, fedSensors...)
	preSensors = append(preSensors, userSensors...)
	preFedSensors = append(preFedSensors, preSensors...)
	resp.Sensors = preFedSensors

	log.WithFields(log.Fields{"entries": len(resp.Sensors)}).Debug("Response")
	restRespSuccess(w, r, &resp, acc, login, nil, "Get all dlp sensors")
}

func handlerDlpRuleList(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	log.WithFields(log.Fields{"URL": r.URL.String()}).Debug("")
	defer r.Body.Close()

	acc, login := getAccessControl(w, r, "")
	if acc == nil {
		return
	}

	query := restParseQuery(r)

	var resp api.RESTDlpRulesData
	resp.Rules = make([]*api.RESTDlpRule, 0)

	rules, err := cacher.GetDlpRules(acc)
	if rules == nil {
		restRespNotFoundLogAccessDenied(w, login, err)
		return
	}

	// Filter
	if len(rules) <= query.start {
		restRespSuccess(w, r, &resp, acc, login, nil, "Get dlp rule list")
		return
	}

	if len(rules) > 1 && len(query.sorts) > 0 {
		// Convert struct slice to interface slice
		var data []interface{} = make([]interface{}, len(rules))
		for i, d := range rules {
			data[i] = d
		}
		// Sort
		restNewSorter(data, query.sorts).Sort()
		for i, d := range data {
			rules[i] = d.(*api.RESTDlpRule)
		}
	} else {
		sort.Slice(rules, func(i, j int) bool { return rules[i].Name < rules[j].Name })
	}

	if query.limit == 0 {
		resp.Rules = rules[query.start:]
	} else {
		var end int
		if query.start+query.limit > len(rules) {
			end = len(rules)
		} else {
			end = query.start + query.limit
		}
		resp.Rules = rules[query.start:end]
	}
	log.WithFields(log.Fields{"entries": len(resp.Rules)}).Debug("Response")
	restRespSuccess(w, r, &resp, acc, login, nil, "Get all dlp rules")
}

func handlerDlpGroupList(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	log.WithFields(log.Fields{"URL": r.URL.String()}).Debug("")
	defer r.Body.Close()

	acc, login := getAccessControl(w, r, "")
	if acc == nil {
		return
	}

	query := restParseQuery(r)
	scope, err := checkScopeParameter(w, query, share.ScopeAll, enumScopeLocal+enumScopeFed+enumScopeAll)
	if err != nil {
		return
	}

	var resp api.RESTDlpGroupsData
	resp.DlpGroups = make([]*api.RESTDlpGroup, 0)
	dlpgroups := cacher.GetAllDlpGroup(scope, acc)
	// Filter
	if len(dlpgroups) <= query.start {
		restRespSuccess(w, r, &resp, acc, login, nil, "Get dlp group list")
		return
	}

	if len(dlpgroups) > 1 && len(query.sorts) > 0 {
		// Convert struct slice to interface slice
		var data []interface{} = make([]interface{}, len(dlpgroups))
		for i, d := range dlpgroups {
			data[i] = d
		}
		// Sort
		restNewSorter(data, query.sorts).Sort()
		for i, d := range data {
			dlpgroups[i] = d.(*api.RESTDlpGroup)
		}
	} else {
		sort.Slice(dlpgroups, func(i, j int) bool { return dlpgroups[i].Name < dlpgroups[j].Name })
	}

	if query.limit == 0 {
		resp.DlpGroups = dlpgroups[query.start:]
	} else {
		var end int
		if query.start+query.limit > len(dlpgroups) {
			end = len(dlpgroups)
		} else {
			end = query.start + query.limit
		}
		resp.DlpGroups = dlpgroups[query.start:end]
	}
	fedDlpGroups := make([]*api.RESTDlpGroup, 0)
	userDlpGroups := make([]*api.RESTDlpGroup, 0)
	for _, dgrp := range resp.DlpGroups {
		if dgrp.CfgType == api.CfgTypeFederal {
			fedDlpGroups = append(fedDlpGroups, dgrp)
		} else {
			userDlpGroups = append(userDlpGroups, dgrp)
		}
	}
	fedDlpGroups = append(fedDlpGroups, userDlpGroups...)
	resp.DlpGroups = fedDlpGroups
	log.WithFields(log.Fields{"entries": len(resp.DlpGroups)}).Debug("all dlp groups")
	restRespSuccess(w, r, &resp, acc, login, nil, "Get all dlp group")
}

func handlerDlpSensorShow(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	log.WithFields(log.Fields{"URL": r.URL.String()}).Debug("")
	defer r.Body.Close()

	acc, login := getAccessControl(w, r, "")
	if acc == nil {
		return
	}

	drsensor := ps.ByName("name")

	dlpsensor, err := cacher.GetDlpSensor(drsensor, acc)
	if dlpsensor == nil {
		restRespNotFoundLogAccessDenied(w, login, err)
		return
	}
	resp := api.RESTDlpSensorData{Sensor: dlpsensor}
	restRespSuccess(w, r, &resp, acc, login, nil, "Get dlp sensor detail")
}

func handlerDlpRuleShow(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	log.WithFields(log.Fields{"URL": r.URL.String()}).Debug("")
	defer r.Body.Close()

	acc, login := getAccessControl(w, r, "")
	if acc == nil {
		return
	}

	name := ps.ByName("name")

	rule, err := cacher.GetDlpRule(name, acc)
	if rule == nil {
		restRespNotFoundLogAccessDenied(w, login, err)
		return
	}
	resp := api.RESTDlpRuleData{Rule: rule}
	restRespSuccess(w, r, &resp, acc, login, nil, "Get dlp rule detail")
}

func handlerDlpGroupShow(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	log.WithFields(log.Fields{"URL": r.URL.String()}).Debug("")
	defer r.Body.Close()

	acc, login := getAccessControl(w, r, "")
	if acc == nil {
		return
	}

	dgroup := ps.ByName("name")

	//Authorize group
	exist, err := cacher.DoesGroupExist(dgroup, acc)
	if !exist {
		log.WithFields(log.Fields{"group": dgroup}).Debug("Group does not exist!")
		restRespNotFoundLogAccessDenied(w, login, err)
		return
	}

	dlpgroup, err := cacher.GetDlpGroup(dgroup, acc)
	if dlpgroup == nil {
		restRespNotFoundLogAccessDenied(w, login, err)
		return
	}
	resp := api.RESTDlpGroupData{DlpGroup: dlpgroup}
	restRespSuccess(w, r, &resp, acc, login, nil, "Get dlp group detail")
}

var regPattern *regexp.Regexp = regexp.MustCompile(`^\.*\*$`)

func wildCardToRegexp(pattern string) string {
	/* Match one or many simple wildcard characters "?" or one "*" with
	   previous token being a letter, number, whitespace or the start of the pattern.
	   Do not expect user's input with 2 continuous "*" characters in the pattern. */
	re := regexp.MustCompile(`(^|\pL|\pN|\s)(\?+|\*)`)
	return re.ReplaceAllStringFunc(pattern, func(match string) string {
		if len(match) == 1 {
			// Convert pattern starts with single "?" or "*" character.
			switch match[0] {
			case '*':
				return ".*"
			case '?':
				return "."
			default:
				return match
			}
		} else if len(match) == 2 {
			// Do not expect user's input with 2 continuous "*" characters in the pattern.
			switch match[1] {
			case '*':
				return string(match[0]) + ".*"
			case '?':
				/* If the pattern starts with 2 continuous "?" characters, convert them to ".*".
				   Additionally, single "?" character will be converted to ".". */
				if match[0] == '?' {
					return ".*"
				} else {
					return string(match[0]) + "."
				}
			default:
				return match
			}
		} else {
			/* If the pattern starts with multiple continuous "?" characters, convert them to ".*".
			   Additionally, convert multiple continuous "?" characters to ".*". */
			if match[1] == '?' {
				if match[0] == '?' {
					return ".*"
				} else {
					return string(match[0]) + ".*"
				}
			} else {
				return match
			}
		}
	})
}

func validateDlpRuleConfig(list []api.RESTDlpRule) error {
	for _, rule := range list {
		if !isObjectNameValid(rule.Name) || len(rule.Name) > api.DlpRuleNameMaxLen {
			log.WithFields(log.Fields{"name": rule.Name, "name_len": len(rule.Name)}).Error("Invalid rule name")
			return fmt.Errorf("dlp rule %s: invalid name format", rule.Name)
		}
		if len(rule.Patterns) == 0 {
			log.WithFields(log.Fields{"name": rule.Name}).Error("Dlp rule must have pattern")
			return fmt.Errorf("dlp rule %s: dlp rule must have pattern", rule.Name)
		}
		if len(rule.Patterns) > api.DlpRulePatternMaxNum {
			log.WithFields(log.Fields{"name": rule.Name, "num": len(rule.Patterns), "max": api.DlpRulePatternMaxNum}).Error("Dlp rule exceed max patterns")
			return fmt.Errorf("dlp rule %s: must have no more than %d patterns", rule.Name, api.DlpRulePatternMaxNum)
		}
		total_len := 0
		for i, pt := range rule.Patterns {
			// bound pattern length for every operator: the datapath concatenates all
			// pattern values into a fixed-size signature buffer regardless of op.
			if len(pt.Value) > api.DlpRulePatternMaxLen {
				log.WithFields(log.Fields{"pattern": pt.Value, "pattern_len": len(pt.Value)}).Error("Invalid pattern length")
				return fmt.Errorf("dlp rule %s: invalid pattern length (%d)", rule.Name, len(pt.Value))
			}
			total_len += len(pt.Value)
			if total_len > api.DlpRulePatternTotalMaxLen {
				log.WithFields(log.Fields{"total": total_len, "max": api.DlpRulePatternTotalMaxLen}).Error("Exceed max total pattern length")
				return fmt.Errorf("dlp rule %s: total pattern length %d exceed max allowed %d", rule.Name, total_len, api.DlpRulePatternTotalMaxLen)
			}
			if pt.Op == share.CriteriaOpRegex || pt.Op == share.CriteriaOpNotRegex {
				if pt.Context != "" &&
					pt.Context != share.DlpPatternContextURI &&
					pt.Context != share.DlpPatternContextHEAD &&
					pt.Context != share.DlpPatternContextBODY &&
					pt.Context != share.DlpPatternContextPACKET {
					log.WithFields(log.Fields{"context": pt.Context}).Error("Invalid pattern context")
					return fmt.Errorf("dlp rule %s: invalid pattern context (%s)", rule.Name, pt.Context)
				}
				rule.Patterns[i].Value = wildCardToRegexp(pt.Value)
				if _, err := pcre.Compile(rule.Patterns[i].Value, 0); err != nil {
					log.WithFields(log.Fields{"error": err}).Error("Invalid regex in pattern criteria")
					return fmt.Errorf("dlp rule %s: invalid regex in pattern criteria (%s)", rule.Name, rule.Patterns[i].Value)
				} else {
					if regPattern.MatchString(rule.Patterns[i].Value) {
						log.WithFields(log.Fields{"error": err}).Error("Invalid regex in pattern criteria")
						return fmt.Errorf("dlp rule %s: invalid regex in pattern criteria (%s)", rule.Name, rule.Patterns[i].Value)
					}
				}
			}
		}
	}
	return nil
}

var maxDlpRuleIDSeed int = 0

// return 0 if a unique id cannot be found
func getDlpRuleID(dlpsensor *share.CLUSDlpSensor) uint32 {
	var idx int = 0
	var maxid int = 0
	var rid int

	if maxDlpRuleIDSeed >= 0x7fffffff {
		log.Error("Reach the max dlp rule id seed")
		return 0
	}
	log.WithFields(log.Fields{"maxDlpRuleIDSeed": maxDlpRuleIDSeed}).Debug("")

	ids := make([]int, len(dlpsensor.RuleList))
	for _, cdr := range dlpsensor.RuleList {
		if cdr.ID < api.MinDlpRuleID {
			continue
		}
		ids[idx] = int(cdr.ID)
		if ids[idx] > maxid {
			maxid = ids[idx]
		}
		idx++
	}

	//each id use up one maxDlpRuleIDSeed count
	if maxDlpRuleIDSeed == 0 && maxid >= api.MinDlpRuleID {
		maxDlpRuleIDSeed = maxDlpRuleIDSeed + (maxid - api.MinDlpRuleID + 1)
	}

	rid = maxDlpRuleIDSeed%(api.MinDlpPredefinedRuleID-api.MinDlpRuleID-1) + api.MinDlpRuleID
	maxDlpRuleIDSeed++

	if rid > maxid {
		return uint32(rid)
	}

	sort.Ints(ids)
	for _, id := range ids {
		if id == 0 {
			continue
		}
		if id != rid {
			return uint32(rid)
		} else {
			rid = id + 1
		}
	}
	if rid < api.MinDlpPredefinedRuleID {
		return uint32(rid)
	} else {
		return 0
	}
}

// lock is already hold when call this function
// clusHelper.AcquireLock(share.CLUSLockPolicyKey, clusterLockWait)
func CreatePredefaultSensor() {
	kv.CreateDefDlpRules(true)
	kv.CreatePreDlpSensor(true)
}

func createDlpSensor(w http.ResponseWriter, conf *api.RESTDlpSensorConfig, cfgType share.TCfgType) error {
	sensor := &share.CLUSDlpSensor{
		Name:          conf.Name,
		Groups:        make(map[string]string),
		RuleListNames: make(map[string]string),
		RuleList:      make(map[string]*share.CLUSDlpRule),
		PreRuleList:   make(map[string][]*share.CLUSDlpRule),
		Predefine:     false,
		CfgType:       cfgType,
	}
	if conf.Comment != nil {
		sensor.Comment = *conf.Comment
	}

	var defsensor *share.CLUSDlpSensor
	defsensor = clusHelper.GetDlpSensor(share.CLUSDlpDefaultSensor)

	/*
	* If the default/predefined dlp sensor is not
	* created in upgrading process, create it here.
	 */
	if defsensor == nil {
		CreatePredefaultSensor()
		defsensor = clusHelper.GetDlpSensor(share.CLUSDlpDefaultSensor)
		if defsensor == nil {
			e := "sensor cannot be created in cluster!"
			log.WithFields(log.Fields{"sensor": sensor.Name}).Error(e)
			restRespErrorMessage(w, http.StatusNotFound, api.RESTErrObjectNotFound, e)
			return errors.New(e)
		}
		log.Debug("Creating predefined sensor!")
	}

	if defsensor.RuleList == nil {
		defsensor.RuleList = make(map[string]*share.CLUSDlpRule)
	}
	if defsensor.PreRuleList == nil {
		defsensor.PreRuleList = make(map[string][]*share.CLUSDlpRule)
	}

	for _, rdr := range *conf.Rules {
		rdr.Name = common.GetInternalDlpRuleName(rdr.Name, sensor.Name)
		cdr := share.CLUSDlpRule{
			Name:    rdr.Name,
			CfgType: cfgType,
		}
		for _, rpt := range rdr.Patterns {
			cdr.Patterns = append(cdr.Patterns, share.CLUSDlpCriteriaEntry{
				Key:     rpt.Key,
				Value:   rpt.Value,
				Op:      rpt.Op,
				Context: rpt.Context,
			})
		}
		cdr.ID = getDlpRuleID(defsensor)
		if cdr.ID == 0 {
			e := "Dlp rule id overflow!"
			log.WithFields(log.Fields{"ID": cdr.ID}).Error(e)
			restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidRequest, e)
			return errors.New(e)
		}

		//save full rule with pattern in default sensor
		defsensor.RuleList[cdr.Name] = &cdr

		//new sensor use this rule, only save name
		sensor.RuleListNames[rdr.Name] = rdr.Name
	}
	//save full rule with pattern in default sensor
	if err := clusHelper.PutDlpSensor(defsensor, false); err != nil {
		log.WithFields(log.Fields{"error": err}).Error("PutDlpSensor")
		return err
	}

	//create new sensor
	if err := clusHelper.PutDlpSensor(sensor, true); err != nil {
		log.WithFields(log.Fields{"error": err}).Error("PutDlpSensor")
		return err
	}

	return nil
}

func handlerDlpSensorCreate(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	log.WithFields(log.Fields{"URL": r.URL.String()}).Debug("")
	defer r.Body.Close()

	acc, login := getAccessControl(w, r, "")
	if acc == nil {
		return
	}

	// Read request
	body, err := io.ReadAll(getDefaultReader(r.Body))
	if err != nil {
		log.WithError(err).Warn("failed to read request body")
	}
	var rconf api.RESTDlpSensorConfigData
	err = json.Unmarshal(body, &rconf)
	if err != nil || rconf.Config == nil {
		log.WithFields(log.Fields{"error": err, "rconf": rconf}).Error("Request error")
		restRespError(w, http.StatusBadRequest, api.RESTErrInvalidRequest)
		return
	}
	if rconf.Config.CfgType == "" {
		rconf.Config.CfgType = api.CfgTypeUserCreated
	}
	if rconf.Config.CfgType != api.CfgTypeUserCreated && rconf.Config.CfgType != api.CfgTypeFederal {
		log.WithFields(log.Fields{"rconf": rconf}).Error("Request error")
		restRespError(w, http.StatusBadRequest, api.RESTErrInvalidRequest)
		return
	}

	conf := rconf.Config
	tcfgtype := utils.ApiCfgTypeToTCfgType[conf.CfgType]

	//check user permission before creation
	if !acc.Authorize(&share.CLUSDlpSensor{Name: conf.Name}, nil) {
		restRespAccessDenied(w, login)
		return
	}

	if len(conf.Name) > api.DlpSensorNameMaxLen {
		e := fmt.Sprintf("Sensor name exceed max %d length!", api.DlpSensorNameMaxLen)
		log.WithFields(log.Fields{"name": conf.Name, "name_length": len(conf.Name)}).Error(e)
		restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidName, e)
		return
	}

	if !isObjectNameValid(conf.Name) {
		e := "Invalid characters in name"
		log.WithFields(log.Fields{"name": conf.Name}).Error(e)
		restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidName, e)
		return
	}
	if conf.Name == share.CLUSDlpDefaultSensor {
		e := "Cannot create sensor with reserved name"
		log.WithFields(log.Fields{"name": conf.Name}).Error(e)
		restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidName, e)
		return
	}
	if tcfgtype == share.UserCreated && strings.HasPrefix(conf.Name, api.FederalGroupPrefix) {
		e := "Cannot create local scope sensor with federal name"
		log.WithFields(log.Fields{"name": conf.Name}).Error(e)
		restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidName, e)
		return
	}
	if tcfgtype == share.FederalCfg && !strings.HasPrefix(conf.Name, api.FederalGroupPrefix) {
		e := "federal scope sensor must start with \"fed.\""
		log.WithFields(log.Fields{"name": conf.Name}).Error(e)
		restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidName, e)
		return
	}

	if cached, err := cacher.DoesDlpSensorExist(conf.Name, acc); cached {
		e := "dlp sensor already exists"
		log.WithFields(log.Fields{"name": conf.Name}).Warn(e)
		restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrDuplicateName, e)
		return
	} else if err == common.ErrObjectAccessDenied {
		restRespNotFoundLogAccessDenied(w, login, err)
		return
	}

	if conf.Comment != nil {
		if len(*conf.Comment) > api.DlpRuleCommentMaxLen {
			e := fmt.Sprintf("Comment exceed max %d characters!", api.DlpRuleCommentMaxLen)
			log.WithFields(log.Fields{"name": conf.Name, "comment_length": len(*conf.Comment)}).Error(e)
			restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidRequest, e)
			return
		}
	}
	if conf.RuleChgList != nil || conf.RuleDelList != nil {
		e := "Cannot change or delete rules when creating sensor"
		log.WithFields(log.Fields{"name": conf.Name}).Error(e)
		restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidRequest, e)
		return
	}
	if conf.Rules == nil {
		rules := make([]api.RESTDlpRule, 0)
		conf.Rules = &rules
	}
	if err := validateDlpRuleConfig(*conf.Rules); err != nil {
		restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidRequest, err.Error())
		return
	}

	if lock, err := lockClusKey(w, share.CLUSLockPolicyKey); err == nil {
		defer clusHelper.ReleaseLock(lock)

		if err := createDlpSensor(w, conf, tcfgtype); err == nil {
			if tcfgtype == share.FederalCfg {
				updateFedRulesRevision([]string{share.FedDlpSensorGrpType}, acc, login)
			}
			restRespSuccess(w, r, nil, acc, login, &rconf, "Create dlp sensor")
			return
		}
	}
	restRespError(w, http.StatusInternalServerError, api.RESTErrFailWriteCluster)
}

func handlerDlpRuleCreate(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	log.WithFields(log.Fields{"URL": r.URL.String()}).Debug("")
	defer r.Body.Close()

	acc, login := getAccessControl(w, r, "")
	if acc == nil {
		return
	}

	// Read request
	body, err := io.ReadAll(getDefaultReader(r.Body))
	if err != nil {
		log.WithError(err).Warn("failed to read request body")
	}
	var rconf api.RESTDlpRuleConfigData
	err = json.Unmarshal(body, &rconf)
	if err != nil || rconf.Config == nil {
		log.WithFields(log.Fields{"error": err, "rconf": rconf}).Error("Request error")
		restRespError(w, http.StatusBadRequest, api.RESTErrInvalidRequest)
		return
	}

	conf := rconf.Config

	rules := make([]api.RESTDlpRule, 0)
	rdr := api.RESTDlpRule{
		Name:     conf.Name,
		Patterns: conf.Patterns,
	}
	rules = append(rules, rdr)

	if err := validateDlpRuleConfig(rules); err != nil {
		restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidRequest, err.Error())
		return
	}

	lock, err := clusHelper.AcquireLock(share.CLUSLockPolicyKey, clusterLockWait)
	if err != nil {
		log.WithFields(log.Fields{"error": err}).Error("Acquire lock error")
		restRespErrorMessage(w, http.StatusInternalServerError, api.RESTErrFailLockCluster, err.Error())
		return
	}
	defer clusHelper.ReleaseLock(lock)

	sensor := clusHelper.GetDlpSensor(share.CLUSDlpDefaultSensor)
	if sensor == nil {
		e := "default dlp sensor doesn't exist"
		log.WithFields(log.Fields{"name": share.CLUSDlpDefaultSensor}).Error(e)
		restRespErrorMessage(w, http.StatusNotFound, api.RESTErrObjectNotFound, e)
		return
	}

	if sensor.RuleList == nil {
		sensor.RuleList = make(map[string]*share.CLUSDlpRule)
	}
	if sensor.PreRuleList == nil {
		sensor.PreRuleList = make(map[string][]*share.CLUSDlpRule)
	}
	prelist, foundInAllPre := sensor.PreRuleList[rdr.Name]
	if foundInAllPre && len(prelist) != 0 {
		e := "predefined rule with same name already exist!"
		log.WithFields(log.Fields{"rulename": rdr.Name}).Error(e)
		restRespErrorMessage(w, http.StatusNotFound, api.RESTErrObjectNotFound, e)
		return
	}
	_, foundInLocal := sensor.RuleList[rdr.Name]
	if foundInLocal {
		e := "rule with same name already exist!"
		log.WithFields(log.Fields{"rulename": rdr.Name}).Error(e)
		restRespErrorMessage(w, http.StatusNotFound, api.RESTErrObjectNotFound, e)
		return
	}
	cdr := share.CLUSDlpRule{
		Name: rdr.Name,
	}
	for _, rpt := range rdr.Patterns {
		cdr.Patterns = append(cdr.Patterns, share.CLUSDlpCriteriaEntry{
			Key:     rpt.Key,
			Value:   rpt.Value,
			Op:      rpt.Op,
			Context: rpt.Context,
		})
	}
	cdr.ID = getDlpRuleID(sensor)
	if cdr.ID == 0 {
		e := "Dlp rule id overflow!"
		log.WithFields(log.Fields{"ID": cdr.ID}).Error(e)
		restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidRequest, e)
		return
	}
	sensor.RuleList[cdr.Name] = &cdr

	if err := clusHelper.PutDlpSensor(sensor, false); err != nil {
		log.WithFields(log.Fields{"error": err}).Error("PutDlpSensor")
		restRespErrorMessage(w, http.StatusInternalServerError, api.RESTErrFailWriteCluster, err.Error())
		return
	}
	restRespSuccess(w, r, nil, acc, login, &rconf, "Create dlp rule")
}

func updateDlpSensor(w http.ResponseWriter, conf *api.RESTDlpSensorConfig, reviewType share.TReviewType, sensor *share.CLUSDlpSensor) error {
	var cfgType share.TCfgType = share.UserCreated
	if reviewType != share.ReviewTypeCRD && sensor.CfgType == share.GroundCfg {
		restRespError(w, http.StatusBadRequest, api.RESTErrOpNotAllowed)
		return errors.New(restErrMessage[api.RESTErrOpNotAllowed])
	} else if reviewType == share.ReviewTypeCRD {
		cfgType = share.GroundCfg
	} else if strings.HasPrefix(sensor.Name, api.FederalGroupPrefix) {
		cfgType = share.FederalCfg
	}

	modified := false
	defsensor := clusHelper.GetDlpSensor(share.CLUSDlpDefaultSensor)

	if defsensor.RuleList == nil {
		defsensor.RuleList = make(map[string]*share.CLUSDlpRule)
	}
	if defsensor.PreRuleList == nil {
		defsensor.PreRuleList = make(map[string][]*share.CLUSDlpRule)
	}
	if conf.Rules != nil {
		if len(sensor.RuleListNames) != len(*conf.Rules) || (conf.Comment != nil && sensor.Comment != *conf.Comment) || sensor.CfgType != cfgType {
			modified = true
		} else {
			// iterate thru rules to see whether we need to update the sensor
		COMPARE_RULES:
			for _, ruleConf := range *conf.Rules {
				if rule, ok := defsensor.RuleList[ruleConf.Name]; ok {
					if len(ruleConf.Patterns) != len(rule.Patterns) {
						modified = true
						break
					} else {
						for idx, ptnConf := range ruleConf.Patterns {
							ptn := rule.Patterns[idx]
							if ptn.Key != ptnConf.Key || ptn.Value != ptnConf.Value || ptn.Op != ptnConf.Op || ptn.Context != ptnConf.Context {
								modified = true
								break COMPARE_RULES
							}
						}
					}
				} else {
					modified = true
					break
				}
			}
		}
	} else {
		modified = true
	}
	if !modified {
		return nil
	}

	if conf.Comment != nil {
		sensor.Comment = *conf.Comment
	}

	if sensor.RuleListNames == nil {
		sensor.RuleListNames = make(map[string]string)
	}

	if conf.Rules != nil { //used by GUI
		var newRuleListNames map[string]string = make(map[string]string)
		var delRuleListNames map[string]string = make(map[string]string)

		//newly created list
		for _, rdr := range *conf.Rules {
			rdr.Name = common.GetInternalDlpRuleName(rdr.Name, sensor.Name)
			newRuleListNames[rdr.Name] = rdr.Name
		}

		//list need to be deleted
		for _, rn := range sensor.RuleListNames { //old
			if _, ok := newRuleListNames[rn]; !ok { //not in new
				delRuleListNames[rn] = rn
			}
		}

		for _, rn := range delRuleListNames {
			_, foundInAll := defsensor.RuleList[rn]

			if foundInAll {
				delete(defsensor.RuleList, rn)
			}
			delete(sensor.RuleListNames, rn)
		}

		if sensor.RuleListNames == nil {
			sensor.RuleListNames = make(map[string]string)
		}

		for _, rdr := range *conf.Rules {
			rdr.Name = common.GetInternalDlpRuleName(rdr.Name, sensor.Name)
			//used by this sensor
			_, foundInLocal := sensor.RuleListNames[rdr.Name]
			//user created rule
			tcdr, foundInAll := defsensor.RuleList[rdr.Name]
			cdr := share.CLUSDlpRule{
				Name:    rdr.Name,
				CfgType: cfgType,
			}
			for _, rpt := range rdr.Patterns {
				cdr.Patterns = append(cdr.Patterns, share.CLUSDlpCriteriaEntry{
					Key:     rpt.Key,
					Value:   rpt.Value,
					Op:      rpt.Op,
					Context: rpt.Context,
				})
			}
			if foundInLocal && foundInAll {
				cdr.ID = tcdr.ID
			} else {
				cdr.ID = getDlpRuleID(defsensor)
				if cdr.ID == 0 {
					e := "Dlp rule id overflow!"
					log.WithFields(log.Fields{"ID": cdr.ID}).Error(e)
					restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidRequest, e)
					return errors.New(e)
				}
			}
			//save full rule with pattern in default sensor
			defsensor.RuleList[cdr.Name] = &cdr
			//sensor use this rule, only save name
			sensor.RuleListNames[rdr.Name] = rdr.Name
		}
	} else { //used by CLI
		if conf.RuleDelList != nil {
			log.Debug("delete dlp rule list used by sensor!")
			for _, rdr := range *conf.RuleDelList {
				origname := rdr.Name
				rdr.Name = common.GetInternalDlpRuleName(rdr.Name, sensor.Name)
				//used by this sensor
				_, foundInLocal := sensor.RuleListNames[rdr.Name]
				//user created rule
				_, foundInAll := defsensor.RuleList[rdr.Name]

				if foundInLocal && foundInAll {
					delete(sensor.RuleListNames, rdr.Name)
					delete(defsensor.RuleList, rdr.Name)
				} else {
					//for upgrade, check rule name without DLPRuleTag
					//used by this sensor
					_, foundInLocal = sensor.RuleListNames[origname]
					//user created rule
					_, foundInAll = defsensor.RuleList[origname]
					if foundInLocal && foundInAll {
						delete(sensor.RuleListNames, origname)
						delete(defsensor.RuleList, origname)
					}
					if !foundInLocal {
						e := "Cannot find dlp rule in this sensor!"
						log.WithFields(log.Fields{"sensor": conf.Name, "rulename": rdr.Name}).Error(e)
						restRespErrorMessage(w, http.StatusNotFound, api.RESTErrObjectNotFound, e)
						return errors.New(e)
					}
					if !foundInAll {
						e := "Cannot find full dlp rule to delete!"
						log.WithFields(log.Fields{"sensor": defsensor.Name, "rulename": rdr.Name}).Error(e)
						restRespErrorMessage(w, http.StatusNotFound, api.RESTErrObjectNotFound, e)
						return errors.New(e)
					}
				}
			}
		}

		if conf.RuleChgList != nil {
			log.Debug("modify dlp rule list used by sensor!")
			for _, rdr := range *conf.RuleChgList {
				origname := rdr.Name
				rdr.Name = common.GetInternalDlpRuleName(rdr.Name, sensor.Name)
				//used by this sensor
				_, foundInLocal := sensor.RuleListNames[rdr.Name]
				//user created rule
				tcdr, foundInAll := defsensor.RuleList[rdr.Name]
				cdr := share.CLUSDlpRule{
					Name:    rdr.Name,
					CfgType: cfgType,
				}
				for _, rpt := range rdr.Patterns {
					cdr.Patterns = append(cdr.Patterns, share.CLUSDlpCriteriaEntry{
						Key:     rpt.Key,
						Value:   rpt.Value,
						Op:      rpt.Op,
						Context: rpt.Context,
					})
				}
				if foundInLocal && foundInAll {
					cdr.ID = tcdr.ID
				} else {
					//for upgrade, check rule name without DLPRuleTag
					//used by this sensor
					_, foundInLocal = sensor.RuleListNames[origname]
					//user created rule
					_, foundInAll = defsensor.RuleList[origname]
					if foundInLocal && foundInAll {
						delete(sensor.RuleListNames, origname)
						delete(defsensor.RuleList, origname)
					}
					cdr.ID = getDlpRuleID(defsensor)
					if cdr.ID == 0 {
						e := "Dlp rule id overflow!"
						log.WithFields(log.Fields{"ID": cdr.ID}).Error(e)
						restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidRequest, e)
						return errors.New(e)
					}
				}
				//save full rule with pattern in default sensor
				defsensor.RuleList[cdr.Name] = &cdr
				//sensor use this rule, only save name
				sensor.RuleListNames[rdr.Name] = rdr.Name
			}
		}
	}
	sensor.CfgType = cfgType

	txn := cluster.Transact()
	defer txn.Close()

	if err := clusHelper.PutDlpSensorTxn(txn, defsensor); err != nil {
		return err
	}
	if err := clusHelper.PutDlpSensorTxn(txn, sensor); err != nil {
		return err
	}
	if _, err := txn.Apply(); err != nil {
		log.WithFields(log.Fields{"error": err}).Error("txn.Apply")
		return err
	}

	return nil
}

func handlerDlpSensorConfig(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	log.WithFields(log.Fields{"URL": r.URL.String()}).Debug("")
	defer r.Body.Close()

	acc, login := getAccessControl(w, r, "")
	if acc == nil {
		return
	}

	name := ps.ByName("name")

	// Read request
	body, err := io.ReadAll(getDefaultReader(r.Body))
	if err != nil {
		log.WithError(err).Warn("failed to read request body")
	}
	var rconf api.RESTDlpSensorConfigData
	err = json.Unmarshal(body, &rconf)
	if err != nil || rconf.Config == nil {
		log.WithFields(log.Fields{"error": err, "rconf": rconf}).Error("Request error")
		restRespError(w, http.StatusBadRequest, api.RESTErrInvalidRequest)
		return
	}

	conf := rconf.Config

	if conf.Name == share.CLUSDlpDefaultSensor {
		e := "Cannot edit sensor with reserved name"
		log.WithFields(log.Fields{"name": conf.Name}).Error(e)
		restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidName, e)
		return
	}

	if conf.Name == share.CLUSDlpCcSensor || conf.Name == share.CLUSDlpSsnSensor ||
		conf.Name == share.CLUSFedDlpSsnSensor || conf.Name == share.CLUSFedDlpCcSensor {
		e := "Cannot edit predefined sensor!"
		log.WithFields(log.Fields{"name": conf.Name}).Error(e)
		restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidRequest, e)
		return
	}

	if conf.Name != name {
		e := "Name mismatch"
		log.WithFields(log.Fields{"name": conf.Name}).Error(e)
		restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidRequest, e)
		return
	}

	if !acc.Authorize(&share.CLUSDlpSensor{Name: name}, nil) {
		restRespAccessDenied(w, login)
		return
	}

	if conf.Comment != nil {
		if len(*conf.Comment) > api.DlpRuleCommentMaxLen {
			e := fmt.Sprintf("Comment exceed max %d characters!", api.DlpRuleCommentMaxLen)
			log.WithFields(log.Fields{"name": conf.Name, "comment_length": len(*conf.Comment)}).Error(e)
			restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidRequest, e)
			return
		}
	}

	if conf.Rules != nil {
		if err := validateDlpRuleConfig(*conf.Rules); err != nil {
			restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidRequest, err.Error())
			return
		}
	}

	if conf.RuleChgList != nil {
		if err := validateDlpRuleConfig(*conf.RuleChgList); err != nil {
			restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidRequest, err.Error())
			return
		}
	}

	if lock, err := lockClusKey(w, share.CLUSLockPolicyKey); err == nil {
		defer clusHelper.ReleaseLock(lock)

		if sensor := clusHelper.GetDlpSensor(name); sensor == nil {
			e := "dlp sensor doesn't exist"
			log.WithFields(log.Fields{"name": name}).Error(e)
			restRespErrorMessage(w, http.StatusNotFound, api.RESTErrObjectNotFound, e)
			return
		} else {
			if err := updateDlpSensor(w, conf, 0, sensor); err == nil {
				if sensor.CfgType == share.FederalCfg {
					updateFedRulesRevision([]string{share.FedDlpSensorGrpType}, acc, login)
				}
				restRespSuccess(w, r, nil, acc, login, &rconf, "Configure dlp sensor")
				return
			}
		}
	}

	restRespError(w, http.StatusInternalServerError, api.RESTErrFailWriteCluster)
}

func handlerDlpRuleConfig(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	log.WithFields(log.Fields{"URL": r.URL.String()}).Debug("")
	defer r.Body.Close()

	acc, login := getAccessControl(w, r, "")
	if acc == nil {
		return
	}

	name := ps.ByName("name")

	// Read request
	body, err := io.ReadAll(getDefaultReader(r.Body))
	if err != nil {
		log.WithError(err).Warn("failed to read request body")
	}
	var rconf api.RESTDlpRuleConfigData
	err = json.Unmarshal(body, &rconf)
	if err != nil || rconf.Config == nil {
		log.WithFields(log.Fields{"error": err, "rconf": rconf}).Error("Request error")
		restRespError(w, http.StatusBadRequest, api.RESTErrInvalidRequest)
		return
	}

	conf := rconf.Config

	if conf.Name != name {
		e := "Name mismatch"
		log.WithFields(log.Fields{"name": conf.Name}).Error(e)
		restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidRequest, e)
		return
	}

	rules := make([]api.RESTDlpRule, 0)
	rdr := api.RESTDlpRule{
		Name:     conf.Name,
		Patterns: conf.Patterns,
	}
	rules = append(rules, rdr)

	if err := validateDlpRuleConfig(rules); err != nil {
		restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidRequest, err.Error())
		return
	}

	lock, err := clusHelper.AcquireLock(share.CLUSLockPolicyKey, clusterLockWait)
	if err != nil {
		log.WithFields(log.Fields{"error": err}).Error("Acquire lock error")
		restRespErrorMessage(w, http.StatusInternalServerError, api.RESTErrFailLockCluster, err.Error())
		return
	}
	defer clusHelper.ReleaseLock(lock)

	sensor := clusHelper.GetDlpSensor(share.CLUSDlpDefaultSensor)
	if sensor == nil {
		e := "default dlp sensor doesn't exist"
		log.WithFields(log.Fields{"name": share.CLUSDlpDefaultSensor}).Error(e)
		restRespErrorMessage(w, http.StatusNotFound, api.RESTErrObjectNotFound, e)
		return
	}

	//all dlp rule entries are saved inside sensor CLUSDlpDefaultSensor
	if sensor.RuleList == nil {
		sensor.RuleList = make(map[string]*share.CLUSDlpRule)
	}
	if sensor.PreRuleList == nil {
		sensor.PreRuleList = make(map[string][]*share.CLUSDlpRule)
	}
	prelist, foundInAllPre := sensor.PreRuleList[rdr.Name]
	if foundInAllPre && len(prelist) != 0 {
		e := "cannot modify predefined rule!"
		log.WithFields(log.Fields{"rulename": rdr.Name}).Error(e)
		restRespErrorMessage(w, http.StatusNotFound, api.RESTErrObjectNotFound, e)
		return
	}
	tcdr, foundInLocal := sensor.RuleList[rdr.Name]
	if !foundInLocal {
		e := "rule does not exist!"
		log.WithFields(log.Fields{"rulename": rdr.Name}).Error(e)
		restRespErrorMessage(w, http.StatusNotFound, api.RESTErrObjectNotFound, e)
		return
	}

	cdr := share.CLUSDlpRule{
		Name: rdr.Name,
	}
	for _, rpt := range rdr.Patterns {
		cdr.Patterns = append(cdr.Patterns, share.CLUSDlpCriteriaEntry{
			Key:     rpt.Key,
			Value:   rpt.Value,
			Op:      rpt.Op,
			Context: rpt.Context,
		})
	}
	cdr.ID = tcdr.ID
	sensor.RuleList[cdr.Name] = &cdr

	if err := clusHelper.PutDlpSensor(sensor, false); err != nil {
		log.WithFields(log.Fields{"error": err}).Error("PutDlpSensor")
		restRespErrorMessage(w, http.StatusInternalServerError, api.RESTErrFailWriteCluster, err.Error())
		return
	}
	restRespSuccess(w, r, nil, acc, login, &rconf, "Edit dlp rule")
}

func processGroupDlpSensors(w http.ResponseWriter, cg *share.CLUSDlpGroup, sensors []api.RESTDlpConfig) error {
	for _, rs := range sensors {
		if (strings.HasPrefix(cg.Name, api.FederalGroupPrefix) && !strings.HasPrefix(rs.Name, api.FederalGroupPrefix)) ||
			(!strings.HasPrefix(cg.Name, api.FederalGroupPrefix) && strings.HasPrefix(rs.Name, api.FederalGroupPrefix)) {
			e := "Federal group must use federal sensor and vice versa!"
			log.WithFields(log.Fields{"name": rs.Name}).Error(e)
			restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidRequest, e)
			return errors.New(e)
		}
		if rs.Name == share.CLUSDlpDefaultSensor {
			e := "Cannot use default sensor in dlp group!"
			log.WithFields(log.Fields{"name": rs.Name}).Error(e)
			restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidRequest, e)
			return errors.New(e)
		}
		if rs.Action != share.DlpRuleActionAllow && rs.Action != share.DlpRuleActionDrop {
			e := "Action is not supported!"
			log.WithFields(log.Fields{"sensor": rs}).Error(e)
			restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidRequest, e)
			return errors.New(e)
		}
		if cs := clusHelper.GetDlpSensor(rs.Name); cs == nil {
			e := "Dlp sensor does not exist"
			log.WithFields(log.Fields{"sensor": rs}).Warn(e)
		}
		cs := share.CLUSDlpSetting{Name: rs.Name, Action: rs.Action}
		if ret, ok := common.MergeDlpSensors(cg.Sensors, &cs); ok {
			cg.Sensors = ret
		}
	}

	return nil
}

func handlerDlpGroupConfig(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	log.WithFields(log.Fields{"URL": r.URL.String()}).Debug("")
	defer r.Body.Close()

	acc, login := getAccessControl(w, r, "")
	if acc == nil {
		return
	}

	name := ps.ByName("name")

	// Read request
	body, err := io.ReadAll(getDefaultReader(r.Body))
	if err != nil {
		log.WithError(err).Warn("failed to read request body")
	}
	var rconf api.RESTDlpGroupConfigData
	err = json.Unmarshal(body, &rconf)
	if err != nil || rconf.Config == nil {
		log.WithFields(log.Fields{"error": err, "rconf": rconf}).Error("Request error")
		restRespError(w, http.StatusBadRequest, api.RESTErrInvalidRequest)
		return
	}

	conf := rconf.Config

	if conf.Name != name {
		e := "Name mismatch"
		log.WithFields(log.Fields{"name": conf.Name}).Error(e)
		restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidRequest, e)
		return
	}
	if cached, err := cacher.GetDlpGroup(conf.Name, acc); cached == nil {
		restRespNotFoundLogAccessDenied(w, login, err)
		return
	} else {
		g, getGrpErr := cacher.GetGroupCache(conf.Name, acc)
		if getGrpErr != nil {
			log.WithError(getGrpErr).Warn("Failed to get group cache")
		}
		if g != nil && g.CfgType == share.GroundCfg {
			restRespError(w, http.StatusBadRequest, api.RESTErrOpNotAllowed)
			return
		}
	}

	lock, err := clusHelper.AcquireLock(share.CLUSLockPolicyKey, clusterLockWait)
	if err != nil {
		restRespErrorMessage(w, http.StatusInternalServerError, api.RESTErrFailLockCluster, err.Error())
		return
	}
	defer clusHelper.ReleaseLock(lock)

	// Read from cluster
	cg := clusHelper.GetDlpGroup(name)
	if cg == nil {
		e := "Dlp group doesn't exist"
		log.WithFields(log.Fields{"name": name}).Error(e)
		restRespErrorMessage(w, http.StatusNotFound, api.RESTErrObjectNotFound, e)
		return
	}

	// Apply dlp changes
	if conf.Status != nil {
		cg.Status = *conf.Status
	}

	if conf.RepSensors != nil { //used by GUI
		//delete existing sensor list used by dlp group
		cg.Sensors = make([]*share.CLUSDlpSetting, 0)

		//add replace sensor list to the dlp group
		if len(*conf.RepSensors) > 0 {
			if err := processGroupDlpSensors(w, cg, *conf.RepSensors); err != nil {
				return
			}
		}
	} else { //used by CLI
		if conf.DelSensors != nil {
			if cg.Sensors == nil {
				cg.Sensors = make([]*share.CLUSDlpSetting, 0)
			}
			if len(*conf.DelSensors) > 0 && len(cg.Sensors) > 0 {
				for _, rs := range *conf.DelSensors {
					var found bool = false
					cs := &share.CLUSDlpSetting{Name: rs, Action: share.DlpRuleActionDrop}
					idx, found := common.FindSensorInDlpGroup(cg.Sensors, cs)
					if found {
						cg.Sensors[idx] = nil
					} else {
						e := "Cannot find sensor to delete!"
						log.WithFields(log.Fields{"sensor": rs}).Error(e)
						//restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrObjectNotFound, e)
					}
				}

				list := make([]*share.CLUSDlpSetting, 0)
				for _, cs := range cg.Sensors {
					if cs != nil {
						list = append(list, cs)
					}
				}
				cg.Sensors = list
			}
		}

		if conf.Sensors != nil {
			if cg.Sensors == nil || len(*conf.Sensors) == 0 {
				cg.Sensors = make([]*share.CLUSDlpSetting, 0)
			}
			if len(*conf.Sensors) > 0 {
				if err := processGroupDlpSensors(w, cg, *conf.Sensors); err != nil {
					return
				}
			}
		}
	}

	// Write dlp group definition into key-value store
	if err := clusHelper.PutDlpGroup(cg, false); err != nil {
		log.WithFields(log.Fields{"error": err}).Error()
		restRespError(w, http.StatusInternalServerError, api.RESTErrFailWriteCluster)
		return
	}
	if cg.CfgType == share.FederalCfg {
		updateFedRulesRevision([]string{share.FedDlpSensorGrpType}, acc, login)
	}
	restRespSuccess(w, r, nil, acc, login, &rconf, "Configure dlp group")
}

func deleteDlpSensor(w http.ResponseWriter, name string, reviewType share.TReviewType, lockOwned bool,
	acc *access.AccessControl, login *loginSession) error {

	if name == share.CLUSDlpDefaultSensor {
		e := "Cannot delete default sensor!"
		log.WithFields(log.Fields{"name": name}).Error(e)
		restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidRequest, e)
		return errors.New(e)
	}

	if name == share.CLUSDlpCcSensor || name == share.CLUSDlpSsnSensor {
		e := "Cannot delete predefined sensor!"
		log.WithFields(log.Fields{"name": name}).Error(e)
		restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrInvalidRequest, e)
		return errors.New(e)
	}

	rdlpsensor, err := cacher.GetDlpSensor(name, acc)
	if rdlpsensor == nil {
		log.WithFields(log.Fields{"name": name}).Error("Fail to get sensor from cache!")
		restRespNotFoundLogAccessDenied(w, login, err)
		return err
	} else if reviewType != share.ReviewTypeCRD && rdlpsensor.CfgType == api.CfgTypeGround {
		restRespError(w, http.StatusBadRequest, api.RESTErrOpNotAllowed)
		return errors.New(restErrMessage[api.RESTErrOpNotAllowed])
	}

	var lock cluster.LockInterface
	if !lockOwned {
		if lock, err = lockClusKey(w, share.CLUSLockPolicyKey); err != nil {
			return err
		}
		defer clusHelper.ReleaseLock(lock)
	}

	dlpsensor := clusHelper.GetDlpSensor(name)
	if dlpsensor == nil {
		log.WithFields(log.Fields{"name": name}).Error("Fail to get dlp sensor!")
		restRespError(w, http.StatusBadRequest, api.RESTErrObjectNotFound)
		return errors.New(restErrMessage[api.RESTErrObjectNotFound])
	}
	defsensor := clusHelper.GetDlpSensor(share.CLUSDlpDefaultSensor)

	txn := cluster.Transact()
	defer txn.Close()

	if defsensor.RuleList == nil {
		defsensor.RuleList = make(map[string]*share.CLUSDlpRule)
	}
	if defsensor.PreRuleList == nil {
		defsensor.PreRuleList = make(map[string][]*share.CLUSDlpRule)
	}
	for _, rn := range dlpsensor.RuleListNames {
		delete(defsensor.RuleList, rn)
	}

	if err := clusHelper.PutDlpSensorTxn(txn, defsensor); err != nil {
		restRespErrorMessage(w, http.StatusInternalServerError, api.RESTErrFailWriteCluster, err.Error())
		return err
	}
	clusHelper.DeleteDlpSensorTxn(txn, name)

	if _, err := txn.Apply(); err != nil {
		log.WithFields(log.Fields{"name": name, "error": err}).Error("txn.Apply")
		restRespErrorMessage(w, http.StatusInternalServerError, api.RESTErrFailWriteCluster, err.Error())
		return err
	}
	if dlpsensor.CfgType == share.FederalCfg {
		updateFedRulesRevision([]string{share.FedDlpSensorGrpType}, acc, login)
	}
	return nil
}

func handlerDlpSensorDelete(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	log.WithFields(log.Fields{"URL": r.URL.String()}).Debug("")
	defer r.Body.Close()

	acc, login := getAccessControl(w, r, "")
	if acc == nil {
		return
	}

	name := ps.ByName("name")

	if err := deleteDlpSensor(w, name, 0, false, acc, login); err == nil {
		restRespSuccess(w, r, nil, acc, login, nil, "Delete dlp sensor")
	}
}

func handlerDlpRuleDelete(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	log.WithFields(log.Fields{"URL": r.URL.String()}).Debug("")
	defer r.Body.Close()

	acc, login := getAccessControl(w, r, "")
	if acc == nil {
		return
	}

	name := ps.ByName("name")

	lock, err := clusHelper.AcquireLock(share.CLUSLockPolicyKey, clusterLockWait)
	if err != nil {
		log.WithFields(log.Fields{"error": err}).Error("Acquire lock error")
		restRespErrorMessage(w, http.StatusInternalServerError, api.RESTErrFailLockCluster, err.Error())
		return
	}
	defer clusHelper.ReleaseLock(lock)

	sensor := clusHelper.GetDlpSensor(share.CLUSDlpDefaultSensor)
	if sensor == nil {
		e := "default dlp sensor doesn't exist"
		log.WithFields(log.Fields{"name": share.CLUSDlpDefaultSensor}).Error(e)
		restRespErrorMessage(w, http.StatusNotFound, api.RESTErrObjectNotFound, e)
		return
	}

	if sensor.RuleList == nil {
		sensor.RuleList = make(map[string]*share.CLUSDlpRule)
	}
	if sensor.PreRuleList == nil {
		sensor.PreRuleList = make(map[string][]*share.CLUSDlpRule)
	}
	rule, found := sensor.RuleList[name]
	if rule.CfgType == share.GroundCfg {
		restRespError(w, http.StatusBadRequest, api.RESTErrOpNotAllowed)
		return
	}
	withSensor := cacher.IsDlpRuleUsedBySensor(name, acc)
	if found && !withSensor {
		delete(sensor.RuleList, name)
	} else {
		cdrlist, found := sensor.PreRuleList[name]
		if found && len(cdrlist) != 0 {
			e := "delete predefined rule not allowed!"
			log.WithFields(log.Fields{"rule": name}).Debug(e)
			restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrObjectNotFound, e)
		} else {
			e := "rule does not exist or is used by sensor(s)!"
			log.WithFields(log.Fields{"rule": name}).Debug(e)
			restRespErrorMessage(w, http.StatusBadRequest, api.RESTErrObjectNotFound, e)
		}
		return
	}

	if err := clusHelper.PutDlpSensor(sensor, false); err != nil {
		restRespErrorMessage(w, http.StatusInternalServerError, api.RESTErrFailWriteCluster, err.Error())
		return
	}
	restRespSuccess(w, r, nil, acc, login, nil, "Delete dlp rule")
}

func dlpConvertToRestAction(act uint32) string {
	switch act {
	case C.DPI_ACTION_ALLOW:
		return share.DlpRuleActionAllow
	case C.DPI_ACTION_DROP:
		return share.DlpRuleActionDrop
	default:
		return share.DlpRuleActionAllow
	}
}

func derivedDlp2Rest(r *share.CLUSDerivedDlpRule) *api.RESTDlpSetting {
	p := &api.RESTDlpSetting{
		Name:   r.Name,
		Action: dlpConvertToRestAction(r.Action),
	}
	return p
}

func parseDerivedDlpRules(dlpRuleMap map[string]*share.CLUSDerivedDlpRuleArray,
	acc *access.AccessControl) []*api.RESTDerivedWorkloadDlpRule {

	wlrs := make([]*api.RESTDerivedWorkloadDlpRule, 0)
	for wlID, arr := range dlpRuleMap {
		var wl *api.RESTWorkloadBrief
		var wlErr error
		if wl, wlErr = cacher.GetWorkloadBrief(wlID, "", acc); wlErr != nil {
			log.WithError(wlErr).Warn("Failed to get workload brief")
		}
		if wl == nil {
			continue
		}
		wlDlpRule := api.RESTDerivedWorkloadDlpRule{
			DlpWorkload: wl,
			Mode:        arr.Mode,
			DefAct:      arr.DefAct,
			ApplyDir:    arr.ApplyDir,
			DlpMacs:     make([]string, 0),
			DlpRules:    make([]*api.RESTDlpSetting, 0),
			WafRules:    make([]*api.RESTDlpSetting, 0),
			Rids:        make([]uint32, 0),
			Wafrids:     make([]uint32, 0),
			RuleType:    arr.RuleType,
		}
		wlDlpRule.DlpMacs = append(wlDlpRule.DlpMacs, arr.WlMacs...)

		for _, r := range arr.DlpRules {
			wlDlpRule.DlpRules = append(wlDlpRule.DlpRules, derivedDlp2Rest(r))
		}

		for _, r := range arr.WafRules {
			wlDlpRule.WafRules = append(wlDlpRule.WafRules, derivedDlp2Rest(r))
		}

		wlDlpRule.Rids = append(wlDlpRule.Rids, arr.Rids...)
		wlDlpRule.Wafrids = append(wlDlpRule.Wafrids, arr.Wafrids...)

		wlrs = append(wlrs, &wlDlpRule)
	}
	return wlrs
}

func handlerDebugDlpWlRuleList(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	log.WithFields(log.Fields{"URL": r.URL.String()}).Debug("")
	defer r.Body.Close()

	acc, login := getAccessControl(w, r, "")
	if acc == nil {
		return
	} else if !authDebugCaller(w, acc, login) {
		return
	}

	query := restParseQuery(r)

	agentID, wlID, err := getAgentWorkloadFromFilter(query.filters, acc)
	if err != nil {
		restRespNotFoundLogAccessDenied(w, login, err)
		return
	}

	var filter share.CLUSFilter
	filter.Workload = wlID
	if dlpRules, err := rpc.GetDerivedDlpRules(agentID, &filter); err != nil {
		log.WithFields(log.Fields{"error": err}).Error()
		restRespErrorMessage(w, http.StatusInternalServerError, api.RESTErrClusterRPCError, "Failed to make the RPC call")
		return
	} else {
		resp := api.RESTDerivedWorkloadDlpRuleData{Rules: parseDerivedDlpRules(dlpRules.DlpRuleMap, acc)}
		restRespSuccess(w, r, &resp, acc, login, nil, "Get derived workload dlp rules")
	}
}

func parseDerivedDlpRuleEntries(dlpRuleEntries []*share.CLUSDerivedDlpRuleEntry,
	acc *access.AccessControl) []*api.RESTDerivedDlpRule {

	rdre := make([]*api.RESTDerivedDlpRule, len(dlpRuleEntries))
	for i, dre := range dlpRuleEntries {
		dlpRuleEntry := &api.RESTDerivedDlpRule{
			Name:     dre.Name,
			ID:       dre.ID,
			Patterns: make([]string, 0),
		}
		dlpRuleEntry.Patterns = append(dlpRuleEntry.Patterns, dre.Patterns...)

		rdre[i] = dlpRuleEntry
	}
	return rdre
}

func handlerDebugDlpRuleList(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	log.WithFields(log.Fields{"URL": r.URL.String()}).Debug("")
	defer r.Body.Close()

	acc, login := getAccessControl(w, r, "")
	if acc == nil {
		return
	} else if !authDebugCaller(w, acc, login) {
		return
	}

	query := restParseQuery(r)

	agentID, _, err := getAgentWorkloadFromFilter(query.filters, acc)
	if err != nil {
		restRespNotFoundLogAccessDenied(w, login, err)
		return
	}

	var filter share.CLUSFilter
	if dlpRuleEntryArr, err := rpc.GetDerivedDlpRuleEntries(agentID, &filter); err != nil {
		log.WithFields(log.Fields{"error": err}).Error()
		restRespErrorMessage(w, http.StatusInternalServerError, api.RESTErrClusterRPCError, "Failed to make the RPC call")
		return
	} else {
		resp := api.RESTDerivedDlpRuleData{Rules: parseDerivedDlpRuleEntries(dlpRuleEntryArr.DlpRuleEntries, acc)}
		restRespSuccess(w, r, &resp, acc, login, nil, "Get derived workload dlp rules")
	}
}

func parseDerivedDlpRuleMacs(dlpRuleMacs []*share.CLUSDerivedDlpRuleMac,
	acc *access.AccessControl) []*api.RESTDerivedDlpRuleMac {
	log.Debug("")

	rmacs := make([]*api.RESTDerivedDlpRuleMac, len(dlpRuleMacs))
	for i, mac := range dlpRuleMacs {
		rdmac := &api.RESTDerivedDlpRuleMac{
			Mac: mac.Mac,
		}
		rmacs[i] = rdmac
	}
	return rmacs
}

func handlerDebugDlpRuleMac(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	log.WithFields(log.Fields{"URL": r.URL.String()}).Debug("")
	defer r.Body.Close()

	acc, login := getAccessControl(w, r, "")
	if acc == nil {
		return
	} else if !authDebugCaller(w, acc, login) {
		return
	}

	query := restParseQuery(r)

	agentID, _, err := getAgentWorkloadFromFilter(query.filters, acc)
	if err != nil {
		restRespNotFoundLogAccessDenied(w, login, err)
		return
	}

	var filter share.CLUSFilter
	if dlpRuleMacArr, err := rpc.GetDerivedDlpRuleMacs(agentID, &filter); err != nil {
		log.WithFields(log.Fields{"error": err}).Error()
		restRespErrorMessage(w, http.StatusInternalServerError, api.RESTErrClusterRPCError, "Failed to make the RPC call")
		return
	} else {
		resp := api.RESTDerivedDlpRuleMacData{Macs: parseDerivedDlpRuleMacs(dlpRuleMacArr.DlpRuleMacs, acc)}
		restRespSuccess(w, r, &resp, acc, login, nil, "Get derived dlp rule macs")
	}
}

func handlerDlpExport(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	log.WithFields(log.Fields{"URL": r.URL.String()}).Debug()
	defer r.Body.Close()

	// allow export no matter it's k8s env or not
	acc, login := getAccessControl(w, r, access.AccessOPRead)
	if acc == nil {
		return
	}

	if !acc.Authorize(&share.CLUSDlpSensor{}, nil) {
		restRespAccessDenied(w, login)
		return
	}

	scope, err := checkExportScope(w, r, share.IMPORT_TYPE_DLP, login)
	if err != nil {
		return
	}

	var rconf api.RESTDlpSensorExport
	body, err := io.ReadAll(getDefaultReader(r.Body))
	if err != nil {
		log.WithError(err).Warn("failed to read request body")
	}
	err = json.Unmarshal(body, &rconf)
	if err != nil {
		log.WithFields(log.Fields{"error": err}).Error("Request error")
		restRespError(w, http.StatusBadRequest, api.RESTErrInvalidRequest)
		return
	}

	// do not support mixed export of fed/local DLP sensors. sensors do not qualify scope are filtered out.
	exportNames := make([]string, 0, len(rconf.Names))
	for _, name := range rconf.Names {
		isFedSensor := strings.HasPrefix(name, api.FederalGroupPrefix)
		if (scope == share.ScopeFed && isFedSensor) || (scope == share.ScopeLocal && !isFedSensor) {
			exportNames = append(exportNames, name)
		} else {
			log.WithFields(log.Fields{"sensor": name, "scope": scope}).Warn("skip")
		}
	}

	exportFileName := "cfgDlpExport.yaml"
	exportType := "DLP sensors"
	if scope == share.ScopeFed {
		exportFileName = "cfgFedDlpExport.yaml"
		exportType = "federal " + exportType
	}

	apiVersion := resource.NvSecurityRuleVersion
	resp := resource.NvDlpSecurityRuleList{
		TypeMeta: metav1.TypeMeta{
			Kind:       resource.NvListKind,
			APIVersion: apiVersion,
		},
		Items: make([]resource.NvDlpSecurityRule, 0, len(exportNames)),
	}

	// export dlp sensors
	var lock cluster.LockInterface
	if lock, err = lockClusKey(w, share.CLUSLockPolicyKey); err != nil {
		return
	}
	defer clusHelper.ReleaseLock(lock)

	apiversion := fmt.Sprintf("%s/%s", common.OEMClusterSecurityRuleGroup, resource.NvDlpSecurityRuleVersion)
	defSensor := clusHelper.GetDlpSensor(share.CLUSDlpDefaultSensor)
	// export selected dlp sensors
	for _, name := range exportNames {
		sensor := clusHelper.GetDlpSensor(name)
		if sensor == nil {
			e := "dlp sensor doesn't exist"
			log.WithFields(log.Fields{"name": name}).Error(e)
			restRespErrorMessage(w, http.StatusNotFound, api.RESTErrObjectNotFound, e)
			return
		}
		if sensor.Predefine {
			continue
		}

		ruleList := make([]*resource.NvSecurityDlpRule, 0, len(sensor.RuleListNames))
		for rName := range sensor.RuleListNames {
			if r, ok := defSensor.RuleList[rName]; ok {
				patterns := make([]api.RESTDlpCriteriaEntry, len(r.Patterns))
				for idx, p := range r.Patterns {
					patterns[idx] = api.RESTDlpCriteriaEntry{
						Key:     p.Key,
						Value:   p.Value,
						Op:      p.Op,
						Context: p.Context,
					}
				}
				if ss := strings.Split(rName, common.DLPRuleTag); len(ss) > 1 {
					r.Name = ss[1] // use simple name for exported sensor's rules
					rule := &resource.NvSecurityDlpRule{
						Name:     &r.Name,
						Patterns: patterns,
					}
					ruleList = append(ruleList, rule)
				}
			}
		}
		kind := resource.NvDlpSecurityRuleKind
		resptmp := resource.NvDlpSecurityRule{
			TypeMeta: metav1.TypeMeta{
				Kind:       kind,
				APIVersion: apiversion,
			},
			ObjectMeta: metav1.ObjectMeta{
				Name: sensor.Name,
			},
			Spec: resource.NvSecurityDlpSpec{
				Sensor: &resource.NvSecurityDlpSensor{
					Name:     sensor.Name,
					RuleList: ruleList,
					Comment:  &sensor.Comment,
				},
			},
		}
		resp.Items = append(resp.Items, resptmp)
	}

	doExport(exportFileName, exportType, rconf.RemoteExportOptions, resp, w, r, acc, login)
}

func handlerDlpImport(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
	log.WithFields(log.Fields{"URL": r.URL.String()}).Debug()
	defer r.Body.Close()

	acc, login := getAccessControl(w, r, "")
	if acc == nil {
		return
	}

	if !acc.Authorize(&share.CLUSDlpSensor{Name: share.CLUSDlpDefaultSensor}, nil) {
		restRespAccessDenied(w, login)
		return
	}

	tid := r.Header.Get("X-Transaction-ID")
	_importHandler(w, r, tid, share.IMPORT_TYPE_DLP, share.PREFIX_IMPORT_DLP, share.PERMS_RUNTIME_POLICIES, acc, login)
}

// if there are multiple yaml documents(separated by "---" line) in the yaml file, only the first document is parsed for import
func importDlp(loginDomainRoles access.DomainRole, importTask share.CLUSImportTask,
	postImportOp kv.PostImportFunc, acc *access.AccessControl, login *loginSession) error {
	log.Debug()
	defer os.Remove(importTask.TempFilename)

	json_data, err := os.ReadFile(importTask.TempFilename)
	if err != nil {
		log.WithError(err).Warn("Failed to read import DLP temp file")
	}
	var secRuleList resource.NvDlpSecurityRuleList
	var secRule resource.NvDlpSecurityRule
	var secRules []resource.NvDlpSecurityRule
	var invalidCrdKind bool
	if err = json.Unmarshal(json_data, &secRuleList); err != nil || len(secRuleList.Items) == 0 {
		if err = json.Unmarshal(json_data, &secRule); err == nil {
			secRules = append(secRules, secRule)
		}
	} else {
		secRules = secRuleList.Items
	}
	for _, r := range secRules {
		if r.APIVersion != "neuvector.com/v1" || r.Kind != resource.NvDlpSecurityRuleKind {
			invalidCrdKind = true
			break
		}
	}
	if invalidCrdKind || len(secRules) == 0 {
		msg := "Invalid security rule(s)"
		log.WithFields(log.Fields{"error": err}).Error(msg)
		postImportOp(errors.New(msg), importTask, loginDomainRoles, "", share.IMPORT_TYPE_DLP)
		return nil
	}

	var inc float32
	var progress float32 // progress percentage

	inc = 90.0 / float32(2+len(secRules))
	parsedDlpCfgs := make([]*resource.NvSecurityParse, 0, len(secRules))
	progress = 6

	importTask.Percentage = int(progress)
	importTask.Status = share.IMPORT_RUNNING
	if putTaskErr := clusHelper.PutImportTask(&importTask); putTaskErr != nil {
		// Suppress error: progress update is non-critical
		log.WithError(putTaskErr).Debug("failed to update import task progress")
	}

	var crdHandler nvCrdHandler
	crdHandler.Init(share.CLUSLockPolicyKey, importCallerRest)
	if crdHandler.AcquireLock(clusterLockWait) {
		defer crdHandler.ReleaseLock()

		// [1]: parse all security rules in the yaml file
		for _, secRule := range secRules {
			parsedCfg, errCount, errMsg, _ := crdHandler.parseCurCrdDlpContent(&secRule, share.ReviewTypeImportDLP, share.ReviewTypeDisplayDLP)
			if errCount > 0 {
				err = errors.New(errMsg)
				break
			}
			if isScopeCfgTypeMismatch(importTask.Scope, parsedCfg.CfgType) {
				err = fmt.Errorf("DLP sensor %s is not allowed for import with scope=%s", parsedCfg.DlpSensorCfg.Name, importTask.Scope)
				break
			}
			parsedDlpCfgs = append(parsedDlpCfgs, parsedCfg)
		}

		if err == nil {
			oneSuccess := false
			progress += inc
			importTask.Percentage = int(progress)
			if putTaskErr := clusHelper.PutImportTask(&importTask); putTaskErr != nil {
				// Suppress error: progress update is non-critical
				log.WithError(putTaskErr).Debug("failed to update import task progress")
			}

			// [2]: import a dlp sensor in the yaml file
			for _, parsedCfg := range parsedDlpCfgs {
				if parsedCfg.DlpSensorCfg != nil {
					var cacheRecord share.CLUSCrdSecurityRule
					// [2] import DLP sensor defined in the yaml file
					if err = crdHandler.crdHandleDlpSensor(parsedCfg.CfgType, parsedCfg.DlpSensorCfg, &cacheRecord, share.ReviewTypeImportDLP); err != nil {
						importTask.Status = err.Error()
						break
					}
					oneSuccess = true
					progress += inc
					importTask.Percentage = int(progress)
					if putTaskErr := clusHelper.PutImportTask(&importTask); putTaskErr != nil {
						// Suppress error: progress update is non-critical
						log.WithError(putTaskErr).Debug("failed to update import task progress")
					}
				}
			}
			importTask.Percentage = 90
			if putTaskErr := clusHelper.PutImportTask(&importTask); putTaskErr != nil {
				// Suppress error: progress update is non-critical
				log.WithError(putTaskErr).Debug("failed to update import task progress")
			}

			if oneSuccess && importTask.Scope == share.ScopeFed {
				updateFedRulesRevision([]string{share.FedDlpSensorGrpType}, acc, login)
			}
		}
	}

	postImportOp(err, importTask, loginDomainRoles, "", share.IMPORT_TYPE_DLP)

	return nil
}

// caller has been verified for federal admin access right
func replaceFedDlpSensorGroups(DlpSensors []*share.CLUSDlpSensor, DlpGroups []*share.CLUSDlpGroup) bool {
	dlpSenMap := make(map[string]*share.CLUSDlpSensor, len(DlpSensors))
	for _, dlpsen := range DlpSensors {
		if dlpsen.CfgType == share.FederalCfg {
			dlpSenMap[dlpsen.Name] = dlpsen
		}
	}
	dlpGrpMap := make(map[string]*share.CLUSDlpGroup, len(DlpGroups))
	for _, dlpgrp := range DlpGroups {
		if dlpgrp.CfgType == share.FederalCfg {
			dlpGrpMap[dlpgrp.Name] = dlpgrp
		}
	}

	lock, err := clusHelper.AcquireLock(share.CLUSLockPolicyKey, clusterLockWait)
	if err != nil {
		log.WithFields(log.Fields{"error": err}).Error("Failed to acquire cluster lock")
		return false
	}
	defer clusHelper.ReleaseLock(lock)

	var defsensor *share.CLUSDlpSensor
	defsensor = clusHelper.GetDlpSensor(share.CLUSDlpDefaultSensor)

	/*
	* If the default/predefined dlp sensor is not
	* created in upgrading process, create it here.
	 */
	if defsensor == nil {
		CreatePredefaultSensor()
		defsensor = clusHelper.GetDlpSensor(share.CLUSDlpDefaultSensor)
		if defsensor == nil {
			e := "sensor cannot be created in cluster!"
			log.Error(e)
			return false
		}
		log.Debug("Creating predefined sensor!")
	}

	if defsensor.RuleList == nil {
		defsensor.RuleList = make(map[string]*share.CLUSDlpRule)
	}
	if defsensor.PreRuleList == nil {
		defsensor.PreRuleList = make(map[string][]*share.CLUSDlpRule)
	}

	txn := cluster.Transact()
	defer txn.Close()

	existingSensors := clusHelper.GetAllDlpSensors()
	for _, esen := range existingSensors {
		//delete all existing fed sensor
		if esen != nil && esen.CfgType == share.FederalCfg {
			for _, rn := range esen.RuleListNames {
				delete(defsensor.RuleList, rn)
			}
			clusHelper.DeleteDlpSensorTxn(txn, esen.Name)
		}
	}
	//replace with synced fed sensor
	for _, dsen := range dlpSenMap {
		if dsen != nil {
			if dsen.Name == share.CLUSFedDlpDefSyncSensor {
				for rname, cdr := range dsen.RuleList {
					cdr.ID = getDlpRuleID(defsensor)
					if cdr.ID == 0 {
						e := "Dlp rule id overflow!"
						log.WithFields(log.Fields{"ID": cdr.ID}).Error(e)
						return false
					}
					defsensor.RuleList[rname] = cdr
				}
				for rname, cdr_list := range dsen.PreRuleList {
					if _, ok := defsensor.PreRuleList[rname]; !ok && rname != share.DlpRuleNameCreditCard {
						defsensor.PreRuleList[rname] = cdr_list
					}
				}
				continue
			}
			if err := clusHelper.PutDlpSensorTxn(txn, dsen); err != nil {
				log.WithFields(log.Fields{"error": err}).Error("PutDlpSensorTxn")
				return false
			}
		}
	}
	if err := clusHelper.PutDlpSensorTxn(txn, defsensor); err != nil {
		return false
	}

	//delete all existing fed dlp group
	existingDlpgrps := clusHelper.GetAllDlpGroups()
	for _, edlpgrp := range existingDlpgrps {
		if edlpgrp != nil && edlpgrp.CfgType == share.FederalCfg {
			if err := clusHelper.DeleteDlpGroup(txn, edlpgrp.Name); err != nil {
				log.WithFields(log.Fields{"error": err}).Error("DeleteDlpGroup")
				return false
			}
		}
	}
	//replace with synced fed group
	for _, dlpgrp := range dlpGrpMap {
		if dlpgrp != nil {
			if err := clusHelper.PutDlpGroupTxn(txn, dlpgrp); err != nil {
				log.WithFields(log.Fields{"error": err}).Error("PutDlpGroupTxn")
				return false
			}
		}
	}

	if ok, err := txn.Apply(); err != nil || !ok {
		log.WithFields(log.Fields{"ok": ok, "error": err}).Error("Atomic write to the cluster failed")
		return false
	}

	return true
}

// delete all fed dlp groups and sensors(caller must be fedAdmin)
func deleteFedDlpGroupSensors() {
	lock, err := clusHelper.AcquireLock(share.CLUSLockPolicyKey, clusterLockWait)
	if err != nil {
		log.WithFields(log.Fields{"error": err}).Error("Failed to acquire cluster lock")
		return
	}
	defer clusHelper.ReleaseLock(lock)

	var defsensor *share.CLUSDlpSensor
	defsensor = clusHelper.GetDlpSensor(share.CLUSDlpDefaultSensor)

	/*
	* If the default/predefined dlp sensor is not
	* created in upgrading process, create it here.
	 */
	if defsensor == nil {
		CreatePredefaultSensor()
		defsensor = clusHelper.GetDlpSensor(share.CLUSDlpDefaultSensor)
		if defsensor == nil {
			e := "sensor cannot be created in cluster!"
			log.Error(e)
			return
		}
		log.Debug("Creating predefined sensor!")
	}

	if defsensor.RuleList == nil {
		defsensor.RuleList = make(map[string]*share.CLUSDlpRule)
	}
	if defsensor.PreRuleList == nil {
		defsensor.PreRuleList = make(map[string][]*share.CLUSDlpRule)
	}

	txn := cluster.Transact()
	defer txn.Close()

	existingDlpgrps := clusHelper.GetAllDlpGroups()
	for _, edlpgrp := range existingDlpgrps {
		if edlpgrp != nil && edlpgrp.CfgType == share.FederalCfg {
			if err := clusHelper.DeleteDlpGroup(txn, edlpgrp.Name); err != nil {
				log.WithError(err).Warn("Failed to delete DLP group")
			}
		}
	}
	existingSensors := clusHelper.GetAllDlpSensors()
	for _, esen := range existingSensors {
		if esen != nil && esen.CfgType == share.FederalCfg {
			for _, rn := range esen.RuleListNames {
				_, foundInAll := defsensor.RuleList[rn]
				if foundInAll {
					delete(defsensor.RuleList, rn)
				}
			}
			clusHelper.DeleteDlpSensorTxn(txn, esen.Name)
		}
	}
	if err := clusHelper.PutDlpSensorTxn(txn, defsensor); err != nil {
		log.WithFields(log.Fields{"error": err}).Error("PutDlpSensorTxn")
		return
	}

	if ok, err := txn.Apply(); err != nil || !ok {
		log.WithFields(log.Fields{"ok": ok, "error": err}).Error("Atomic write to the cluster failed")
	}
}

func fedCreateDlpSensor(conf *api.RESTDlpSensorConfig, cfgType share.TCfgType) error {
	if conf.Rules != nil {
		if err := validateDlpRuleConfig(*conf.Rules); err != nil {
			return err
		}
	}
	sensor := &share.CLUSDlpSensor{
		Name:          conf.Name,
		Groups:        make(map[string]string),
		RuleListNames: make(map[string]string),
		RuleList:      make(map[string]*share.CLUSDlpRule),
		PreRuleList:   make(map[string][]*share.CLUSDlpRule),
		Predefine:     false,
		CfgType:       cfgType,
	}
	if conf.Comment != nil {
		sensor.Comment = *conf.Comment
	}

	var defsensor *share.CLUSDlpSensor = clusHelper.GetDlpSensor(share.CLUSDlpDefaultSensor)

	if defsensor == nil {
		e := "sensor cannot be created in cluster!"
		log.WithFields(log.Fields{"sensor": sensor.Name}).Error(e)
		return errors.New(e)
	}

	if defsensor.RuleList == nil {
		defsensor.RuleList = make(map[string]*share.CLUSDlpRule)
	}
	if defsensor.PreRuleList == nil {
		defsensor.PreRuleList = make(map[string][]*share.CLUSDlpRule)
	}

	for _, rdr := range *conf.Rules {
		rdr.Name = common.GetInternalDlpRuleName(rdr.Name, sensor.Name)
		cdr := share.CLUSDlpRule{
			Name:    rdr.Name,
			CfgType: cfgType,
		}
		for _, rpt := range rdr.Patterns {
			cdr.Patterns = append(cdr.Patterns, share.CLUSDlpCriteriaEntry{
				Key:     rpt.Key,
				Value:   rpt.Value,
				Op:      rpt.Op,
				Context: rpt.Context,
			})
		}
		cdr.ID = getDlpRuleID(defsensor)
		if cdr.ID == 0 {
			e := "Dlp rule id overflow!"
			log.WithFields(log.Fields{"ID": cdr.ID}).Error(e)
			return errors.New(e)
		}

		//save full rule with pattern in default sensor
		defsensor.RuleList[cdr.Name] = &cdr

		//new sensor use this rule, only save name
		sensor.RuleListNames[rdr.Name] = rdr.Name
	}
	//save full rule with pattern in default sensor
	if err := clusHelper.PutDlpSensor(defsensor, false); err != nil {
		log.WithFields(log.Fields{"error": err}).Error("PutDlpSensor")
		return err
	}

	//create new sensor
	if err := clusHelper.PutDlpSensor(sensor, true); err != nil {
		log.WithFields(log.Fields{"error": err}).Error("PutDlpSensor")
		return err
	}

	return nil
}

func processFedGroupDlpSensors(cg *share.CLUSDlpGroup, sensors []api.RESTDlpConfig) error {
	log.Debug("")
	isFedGroup := strings.HasPrefix(cg.Name, api.FederalGroupPrefix)
	for _, rs := range sensors {
		isFedSensor := strings.HasPrefix(rs.Name, api.FederalGroupPrefix)
		if isFedGroup != isFedSensor {
			e := "Federal group must use federal sensor and vice versa!"
			log.WithFields(log.Fields{"name": rs.Name}).Error(e)
			return errors.New(e)
		}
		if rs.Name == share.CLUSDlpDefaultSensor {
			e := "Cannot use default sensor in dlp group!"
			log.WithFields(log.Fields{"name": rs.Name}).Error(e)
			return errors.New(e)
		}
		if rs.Action != share.DlpRuleActionAllow && rs.Action != share.DlpRuleActionDrop {
			e := "Action is not supported!"
			log.WithFields(log.Fields{"sensor": rs}).Error(e)
			return errors.New(e)
		}
		cs := share.CLUSDlpSetting{Name: rs.Name, Action: rs.Action}
		if ret, ok := common.MergeDlpSensors(cg.Sensors, &cs); ok {
			cg.Sensors = ret
		}
	}

	return nil
}

func fedDlpSensorPromote(cs *api.RESTDlpSensor, acc *access.AccessControl, login *loginSession) {
	log.Debug("")
	fedSenName := fmt.Sprintf("%s%s", api.FederalGroupPrefix, cs.Name)
	rules := make([]api.RESTDlpRule, 0)
	conf := &api.RESTDlpSensorConfig{
		Name:        fedSenName,
		RuleChgList: nil,
		RuleDelList: nil,
		Rules:       nil,
		Comment:     &cs.Comment,
		CfgType:     api.CfgTypeFederal,
	}
	for _, rl := range cs.RuleList {
		rul := api.RESTDlpRule{
			Name:     rl.Name,
			Patterns: rl.Patterns,
			CfgType:  api.CfgTypeFederal,
		}
		rules = append(rules, rul)
	}
	conf.Rules = &rules

	if len(conf.Name) > api.DlpSensorNameMaxLen {
		e := fmt.Sprintf("Sensor name exceed max %d length!", api.DlpSensorNameMaxLen)
		log.WithFields(log.Fields{"name": conf.Name, "name_length": len(conf.Name)}).Error(e)
		return
	}

	if cached, err := cacher.DoesDlpSensorExist(conf.Name, acc); cached {
		e := "dlp sensor already exists"
		log.WithFields(log.Fields{"name": conf.Name}).Warn(e)
		return
	} else if err == common.ErrObjectAccessDenied {
		e := "access denied"
		log.WithFields(log.Fields{"name": conf.Name}).Error(e)
		return
	}

	if conf.Rules == nil {
		rules := make([]api.RESTDlpRule, 0)
		conf.Rules = &rules
	}
	if err := fedCreateDlpSensor(conf, utils.ApiCfgTypeToTCfgType[conf.CfgType]); err == nil {
		updateFedRulesRevision([]string{share.FedDlpSensorGrpType}, acc, login)
	}
}

func fedDlpGroupConfig(dlpgrp *api.RESTDlpGroup, acc *access.AccessControl, login *loginSession) {
	log.Debug("")
	fedGrpName := fmt.Sprintf("%s%s", api.FederalGroupPrefix, dlpgrp.Name)
	rsensors := make([]api.RESTDlpConfig, 0)
	conf := &api.RESTDlpGroupConfig{
		Name:       fedGrpName,
		Status:     &dlpgrp.Status,
		DelSensors: nil,
		Sensors:    nil,
		RepSensors: nil,
	}
	for _, rds := range dlpgrp.Sensors {
		rdc := api.RESTDlpConfig{
			Name:    fmt.Sprintf("%s%s", api.FederalGroupPrefix, rds.Name),
			Action:  rds.Action,
			Comment: rds.Comment,
		}
		rsensors = append(rsensors, rdc)
	}
	conf.RepSensors = &rsensors

	// Read from cluster
	cg := clusHelper.GetDlpGroup(dlpgrp.Name)
	if cg == nil {
		e := "Dlp group doesn't exist"
		log.WithFields(log.Fields{"name": dlpgrp.Name}).Error(e)
		return
	}
	cg.Name = fedGrpName
	cg.CfgType = share.FederalCfg
	// Apply dlp changes
	if conf.Status != nil {
		cg.Status = *conf.Status
	}

	if conf.RepSensors != nil { //used by GUI
		//delete existing sensor list used by dlp group
		cg.Sensors = make([]*share.CLUSDlpSetting, 0)

		//add replace sensor list to the dlp group
		if len(*conf.RepSensors) > 0 {
			if err := processFedGroupDlpSensors(cg, *conf.RepSensors); err != nil {
				return
			}
		}
	}
	// Write dlp group definition into key-value store
	if err := clusHelper.PutDlpGroup(cg, false); err != nil {
		log.WithFields(log.Fields{"error": err}).Error()
		return
	}
	if cg.CfgType == share.FederalCfg {
		updateFedRulesRevision([]string{share.FedDlpSensorGrpType}, acc, login)
	}
}

func promoteFedDlpGroup(grpName string, acc *access.AccessControl, login *loginSession) {
	log.Debug("")
	cg := clusHelper.GetDlpGroup(grpName) //local
	if cg == nil || len(cg.Sensors) <= 0 {
		log.WithFields(log.Fields{"group": grpName}).Debug("Local dlp group does not exist")
		return
	}
	for _, sensor := range cg.Sensors { //local
		cs, getDlpErr := cacher.GetDlpSensor(sensor.Name, acc)
		if getDlpErr != nil {
			log.WithError(getDlpErr).Warn("Failed to get DLP sensor")
		}
		if cs != nil {
			fedDlpSensorPromote(cs, acc, login)
		}
	}
	fedGrpName := fmt.Sprintf("%s%s", api.FederalGroupPrefix, grpName)
	fedcg := clusHelper.GetDlpGroup(fedGrpName)
	if fedcg == nil {
		log.WithFields(log.Fields{"group": fedGrpName}).Debug("Fed dlp group does not exist yet, create one")
		dlpgroup := &share.CLUSDlpGroup{
			Name:    fedGrpName,
			Status:  true,
			Sensors: make([]*share.CLUSDlpSetting, 0),
			CfgType: share.FederalCfg,
		}
		if err := clusHelper.PutDlpGroup(dlpgroup, true); err != nil {
			log.WithFields(log.Fields{"error": err}).Error("Put dlp group fail")
			return
		}
	}
	cached, getDlpGrpErr := cacher.GetDlpGroup(grpName, acc)
	if getDlpGrpErr != nil {
		log.WithError(getDlpGrpErr).Warn("Failed to get DLP group")
	}
	if cached == nil {
		log.WithFields(log.Fields{"group": grpName}).Debug("Local dlp group does not exist.")
		return
	}
	fedDlpGroupConfig(cached, acc, login)
}
