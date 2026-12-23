package rest

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"
	admissionv1beta1 "k8s.io/api/admission/v1beta1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/neuvector/neuvector/controller/api"
	v1 "github.com/neuvector/neuvector/controller/k8sapi/v1"
	"github.com/neuvector/neuvector/controller/resource"
	"github.com/neuvector/neuvector/share"
	"github.com/neuvector/neuvector/share/cluster"
	"github.com/neuvector/neuvector/share/global"
	"github.com/neuvector/neuvector/share/utils"
)

// for saving CRD requests to kv for async processing later
// sender of buffered/unbuffered channel could be blocked but the crd webhook handler cannot be blocked.
// so we leverage time.Timer to achieve "return decline to crd webhook client" when there are too many crd requests waiting to be queued to kv
type tCrdRequestsMgr struct {
	capacity        int
	reloadRecords   uint32 // > 0 : lead changed. reload wor release recordList
	dur             time.Duration
	crdReqProcTimer *time.Timer // for processing CRD request on the backend
	buffer          chan *admissionv1beta1.AdmissionReview
}

var crdReqMgr *tCrdRequestsMgr

func (q *tCrdRequestsMgr) init(capacity int) {
	if capacity < 8 {
		capacity = 8
	}
	q.capacity = capacity
	q.dur = time.Duration(time.Second * 10)
	q.crdReqProcTimer = time.NewTimer(q.dur)
	q.buffer = make(chan *admissionv1beta1.AdmissionReview, capacity)
}

func (q *tCrdRequestsMgr) reloadRecordList() {
	atomic.StoreUint32(&q.reloadRecords, 1)
}

func (q *tCrdRequestsMgr) scheduleKvEnqueue(ar *admissionv1beta1.AdmissionReview) bool {
	sent := false
	select {
	case q.buffer <- ar:
		sent = true
	default:
	}
	time.Sleep(time.Second)

	return sent
}

func (q *tCrdRequestsMgr) kvCrdEnqueueProc() {
	osSignalChan := make(chan os.Signal, 1)
	signal.Notify(osSignalChan, syscall.SIGINT, syscall.SIGTERM)
LOOP:
	for {
		select {
		case <-osSignalChan:
			log.Info("Got OS shutdown signal, shutting down crd kv queue gracefully...")
			break LOOP
		case ar := <-q.buffer:
			if detail, err := q.crdProcEnqueue(ar); err != nil {
				crUid := ""
				req := ar.Request
				var raw []byte
				var secRulePartial v1.NvSecurityRulePartial
				if req.Operation == "DELETE" {
					raw = req.OldObject.Raw
				} else {
					raw = req.Object.Raw
				}
				if err := json.Unmarshal(raw, &secRulePartial); err == nil {
					crUid = string(secRulePartial.GetUID())
				}
				msg := fmt.Sprintf("CRD request(%s %s %s %s) Failed", req.Operation, req.Kind.Kind, req.Name, crUid)
				k8sResourceLog(share.CLUSEvCrdErrDetected, msg, []string{detail})
				log.WithFields(log.Fields{"error": err}).Error(detail)
			}
		}
	}
}

func (q *tCrdRequestsMgr) crdProcEnqueue(ar *admissionv1beta1.AdmissionReview) (string, error) {
	var ruleNs string
	req := ar.Request
	if req.Kind.Kind == resource.NvSecurityRuleKind {
		ruleNs = req.Namespace
	} else {
		ruleNs = "default"
	}
	// each crd event have unique UID and use this as part of key to save the crd content
	// Also put this name in the crd event queue for process rutaines to hand in order
	// It also can prevent controller crash, except the one already dequeued may lost
	name := fmt.Sprintf("%s-%s-%s-%s", req.Kind.Kind, ruleNs, req.Name, req.UID)

	// This lock is shared between goroutines handle this queue only, so it is ok to wait long
	lock, err := clusHelper.AcquireLock(share.CLUSLockCrdQueueKey, time.Minute*5)
	if err != nil {
		return "Crd enqueue Acquire crd lock error", err
	}
	defer clusHelper.ReleaseLock(lock)
	// first save the whole content of crd, key is the unique name contain UID
	var crdQueue share.CLUSCrdRecord
	crdQueue.CrdRecord = ar
	if req.Operation == "UPDATE" { // there is no need to save OldObject.Raw because we only check Object.Raw for UPDATE requests
		crdQueue.CrdRecord.Request.OldObject.Raw = nil
	}
	if err := clusHelper.PutCrdRecord(&crdQueue, name); err != nil {
		return "Enqueu crd put error", err
	}

	// second save the unique name of the crd event in the queue for orderly process
	crdEventQueue := clusHelper.GetCrdEventQueue()
	if crdEventQueue == nil {
		crdEventQueue = new(share.CLUSCrdEventRecord)
	}
	crdEventQueue.CrdEventRecord = append(crdEventQueue.CrdEventRecord, name)
	if err := clusHelper.PutCrdEventQueue(crdEventQueue); err != nil {
		errStr := err.Error()
		if strings.HasPrefix(errStr, "zip data(") && strings.HasSuffix(errStr, ") too big") {
			if req.Operation == "DELETE" && len(crdEventQueue.CrdEventRecord) > 0 {
				// failed to queue CRD DELETE request because crdEventQueue.CrdEventRecord is full(by kv key size limitation).
				j := 0 // new index
				found := false
				namePrefix := fmt.Sprintf("%s-%s-%s-", req.Kind.Kind, ruleNs, req.Name)
				// 1. remove this request from the queue
				crdEventQueue.CrdEventRecord = crdEventQueue.CrdEventRecord[:len(crdEventQueue.CrdEventRecord)-1]
				// 2. go thru the queue entries & delete those that have the same CR name (i.e. the prior CREATE/UPDATE requests for this DELETE request are not processed yet)
				for i, n := range crdEventQueue.CrdEventRecord {
					// the last entity in the name is req.UID which is different in each request for the same CR object
					if strings.HasPrefix(n, namePrefix) && ((len(namePrefix) + 36) == len(n)) {
						found = true
					} else {
						crdEventQueue.CrdEventRecord[j] = crdEventQueue.CrdEventRecord[i]
						j += 1
					}
				}
				if found {
					// 3. if any queue entry is deleted, append this DELETE request to the queue.
					crdEventQueue.CrdEventRecord = crdEventQueue.CrdEventRecord[:j]
					crdEventQueue.CrdEventRecord = append(crdEventQueue.CrdEventRecord, name)
					err = clusHelper.PutCrdEventQueue(crdEventQueue)
					// => TODO : what if it fails again because the key value size is still too big?
				}
				if err == nil {
					return "", nil
				}
			}
		}
		if deleteErr := clusHelper.DeleteCrdRecord(name); deleteErr != nil {
			log.WithFields(log.Fields{"error": deleteErr}).Error("DeleteCrdRecord")
		}
		return fmt.Sprintf("Enqueu crd event put error(%d entries)", len(crdEventQueue.CrdEventRecord)), err
	}
	return "", nil
}

func (q *tCrdRequestsMgr) deleteCrInK8s(rscType, recordName string, crdSecRule interface{}) {
	if crdSecRule == nil {
		return
	}

	var err error
	for i := 0; i < 5; i++ {
		err = global.ORCH.DeleteResource(rscType, crdSecRule)
		if err == nil || !strings.Contains(err.Error(), " 404 ") {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		log.WithFields(log.Fields{"rscType": rscType, "error": err}).Error(recordName)
	}
}

func (q *tCrdRequestsMgr) writeCrOpEvent(kind, recordName, uid string, ev share.TLogEvent, msg string, subMsgs []string) {
	detail := make([]string, 0, len(subMsgs))
	for _, subMsg := range subMsgs {
		if subMsg != "" {
			detail = append(detail, subMsg)
		}
	}
	k8sResourceLog(ev, msg, detail)
}

// The process thread do it periodically every 10s
// First it will dequeue first crd event name.
// Second it will use the name to find the crd content
// Third it will call process. if failed a crd delete will issued to remove from k8s
func (q *tCrdRequestsMgr) crdQueueProc() {
	var recordList map[string]*share.CLUSCrdSecurityRule

	// To suppress this warning
	// the for { select { ... } } construct here is intentional: it's used for continuous polling
	// with a select statement that checks for multiple events without ending the loop.
	//nolint:gosimple
	for range q.crdReqProcTimer.C {
		// after wake-up the thread will try to drain crd event queue
	NEXT_CRD:
		if leader := atomic.LoadUint32(&_isLeader); leader != 1 {
			// this controller is not lead
			if len(recordList) > 0 {
				recordList = make(map[string]*share.CLUSCrdSecurityRule)
			}
			q.crdReqProcTimer.Reset(q.dur)
			continue
		}

		// add peek at beginning to avoid lock everytime.
		crdEventsCount := clusHelper.GetCrdEventQueueCount()
		if crdEventsCount == 0 {
			q.crdReqProcTimer.Reset(q.dur)
			continue
		}
		lock, err := clusHelper.AcquireLock(share.CLUSLockCrdQueueKey, time.Minute*5)
		if err != nil {
			log.WithFields(log.Fields{"error": err}).Error("Dequeue Acquire crd lock error")
			q.crdReqProcTimer.Reset(q.dur)
			continue
		}
		// reread the kv after lock
		// First get the name of the crd in event queue, this queue keep the event order
		crdEventQueue := clusHelper.GetCrdEventQueue()
		if crdEventQueue == nil || len(crdEventQueue.CrdEventRecord) == 0 {
			// never have crd event so the store key never extablished
			clusHelper.ReleaseLock(lock)
			q.crdReqProcTimer.Reset(q.dur)
			continue
		}
		name := crdEventQueue.CrdEventRecord[0]
		// dequeue the first event from head
		crdEventQueue.CrdEventRecord = crdEventQueue.CrdEventRecord[1:]
		if len(crdEventQueue.CrdEventRecord) == 0 {
			// release the under laying slice memory when queue is empty.
			crdEventQueue.CrdEventRecord = nil
		}
		if err := clusHelper.PutCrdEventQueue(crdEventQueue); err != nil {
			log.WithFields(log.Fields{"Dequeu crd event put error": err}).Error()
			clusHelper.ReleaseLock(lock)
			q.crdReqProcTimer.Reset(q.dur)
			continue
		}
		// Second use the name go get the content of the crd
		crdProcRecord := clusHelper.GetCrdRecord(name)
		if crdProcRecord == nil {
			log.WithFields(log.Fields{"Dequeu crd can't find record": name}).Error()
			clusHelper.ReleaseLock(lock)
			q.crdReqProcTimer.Reset(q.dur)
			continue
		}
		if err := clusHelper.DeleteCrdRecord(name); err != nil {
			log.WithFields(log.Fields{"error": err}).Error("DeleteCrdRecord")
		}
		clusHelper.ReleaseLock(lock)

		var lockKey string
		var crdHandler nvCrdHandler
		record := crdProcRecord.CrdRecord
		switch record.Request.Kind.Kind {
		case resource.NvAdmCtrlSecurityRuleKind:
			lockKey = share.CLUSLockAdmCtrlKey
		default:
			lockKey = share.CLUSLockPolicyKey
		}
		crdHandler.Init(lockKey, importCallerK8s)
		retryCount := 0
		req := record.Request // *admissionv1beta1.AdmissionRequest
		crdEventsCount = len(crdEventQueue.CrdEventRecord)

		var kind string
		var rscType string
		var secRulePartial v1.NvSecurityRulePartial
		var crdSecRule interface{}
		var errCount, cachedRecords int
		var errMsg string
		var crInfo, crWarning string
		var usedTime int64
		var processed bool
		var crdHash string

		err = nil
		kind = req.Kind.Kind
		rscType = req.Resource.Resource
		ruleNs := req.Namespace
		if req.Namespace == "" {
			ruleNs = "default"
		}
		recordName := fmt.Sprintf("%s-%s-%s", kind, ruleNs, req.Name)

		switch req.Operation {
		case "DELETE":
			if err = json.Unmarshal(req.OldObject.Raw, &secRulePartial); err == nil {
				kind = secRulePartial.Kind
				if req.Name == "" {
					req.Name = secRulePartial.GetName()
				}
				crdHandler.crUid = string(secRulePartial.GetUID())
				crdHandler.mdName = req.Name
			} else {
				errCount = 1
				errMsg = "CRD Rule format error"
			}
		case "CREATE", "UPDATE":
			if crdSecRule, err = resource.CreateNvCrdObject(rscType); crdSecRule != nil {
				if err = json.Unmarshal(req.Object.Raw, crdSecRule); err == nil {
					crdHash, _, err = crdHandler.getCrInfo(crdSecRule)
					if kind == resource.NvSecurityRuleKind || kind == resource.NvClusterSecurityRuleKind {
						if req.Namespace != "" {
							// if the namespace of the CR does not exist in k8s, skip processing this CREATE/DELETE request
							_, err2 := global.ORCH.GetResource(resource.RscTypeNamespace, "", req.Namespace)
							if err2 != nil && strings.Contains(err2.Error(), " 404 ") {
								crInfo = "namespace not found"
								goto SKIP_CRD_HANDLER
							}
						}
					}
				}
			} else {
				err = fmt.Errorf("unsupported Kubernetes resource type (%s)", err.Error())
			}
			if err != nil {
				errCount = 1
				errMsg = "CRD Rule format error"
			} else {
				if crdHandler.mdName != "" && rscType != "" {
					if obj, err := global.ORCH.GetResource(rscType, req.Namespace, crdHandler.mdName); err == nil {
						if o, ok := obj.(metav1.Object); ok {
							if crdHandler.crUid != string(o.GetUID()) {
								// cr in k8s & crd request's uid are different!
								errCount = 1
								errMsg = fmt.Sprintf("UID in Kubernetes is %s but UID in request is %s", string(o.GetUID()), crdHandler.crUid)
							}
						}
					}
				}
			}
		}

	RETRY_POLICY_LOCK:
		if errCount == 0 {
			if !crdHandler.AcquireLock(2 * clusterLockWait) {
				if retryCount > 3 {
					log.WithFields(log.Fields{"retryCount": retryCount}).Error("Crd dequeu proc Plicy lock FAILED")
					// push req back to kv queue
					if _, err := q.crdProcEnqueue(record); err != nil { // record is *admissionv1beta1.AdmissionReview
						log.WithFields(log.Fields{"error": err}).Error("crdProcEnqueue")
					}
					q.crdReqProcTimer.Reset(time.Duration(time.Second))
					continue
				} else {
					retryCount++
					log.WithFields(log.Fields{"retryCount": retryCount}).Error("Policy lock retry on proc crd")
					goto RETRY_POLICY_LOCK
				}
			}

			if kind == resource.NvSecurityRuleKind || kind == resource.NvClusterSecurityRuleKind {
				// only lead controller reaches here
				reload := atomic.SwapUint32(&q.reloadRecords, 0)
				if reload > 0 || len(recordList) == 0 {
					recordList = clusHelper.GetCrdSecurityRuleRecordList(resource.NvSecurityRuleKind)
				}
			}

			before := time.Now()
			crInfo, crWarning, errMsg, errCount, cachedRecords, processed = crdHandler.crdSecRuleHandler(req, kind, crdHash, crdSecRule, recordList)
			usedTime = time.Since(before).Milliseconds()
			crdHandler.ReleaseLock()

			if errMsg != "" {
				errMsg = fmt.Sprintf("Error: %s", errMsg)
			}
		}

	SKIP_CRD_HANDLER:
		logFields := log.Fields{
			"crdName":        recordName,
			"op":             req.Operation,
			"queued":         crdEventsCount,
			"cached_records": cachedRecords,
			"used_time":      usedTime,
		}
		// write event about handling result
		detail := []string{fmt.Sprintf("%s %s", req.Operation, crdHandler.crUid), crInfo, crWarning, errMsg}
		if crWarning != "" {
			log.WithFields(log.Fields{"recordName": recordName}).Warn(crWarning)
		}
		if !processed {
			msg := fmt.Sprintf("CRD %s Skipped", recordName)
			q.writeCrOpEvent(kind, recordName, crdHandler.crUid, share.CLUSEvCrdSkipped, msg, detail)
			log.WithFields(logFields).Info("CRD skipped")
		} else {
			switch req.Operation {
			case "DELETE":
				msg := fmt.Sprintf("CRD %s", recordName)
				q.writeCrOpEvent(kind, recordName, crdHandler.crUid, share.CLUSEvCrdRemoved, msg, detail)
				log.WithFields(logFields).Info("CRD deleted")
			case "CREATE", "UPDATE":
				if errCount > 0 {
					q.deleteCrInK8s(rscType, recordName, crdSecRule)
					msg := fmt.Sprintf("CRD %s Removed", recordName)
					q.writeCrOpEvent(kind, recordName, crdHandler.crUid, share.CLUSEvCrdErrDetected, msg, detail)
					log.WithFields(logFields).Error("Failed to add CRD")
				} else {
					msg := fmt.Sprintf("CRD %s Processed", recordName)
					q.writeCrOpEvent(kind, recordName, crdHandler.crUid, share.CLUSEvCrdImported, msg, detail)
					log.WithFields(logFields).Info("CRD processed")
				}
			}
		}
		// time.Sleep(time.Second)
		goto NEXT_CRD
	}
}

func (whsvr *WebhookServer) crdserveK8s(w http.ResponseWriter, r *http.Request, body []byte) {
	ar := admissionv1beta1.AdmissionReview{}
	if _, _, err := deserializer.Decode(body, nil, &ar); err != nil {
		log.WithFields(log.Fields{"error": err}).Error("can't decode body")
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	} else {
		var reqUpdateByK8sGC bool
		var skipUpdateReqByK8sGC bool
		var reqOp admissionv1beta1.Operation

		if ar.Request != nil {
			reqOp = ar.Request.Operation
			if reqOp == admissionv1beta1.Update && ar.Request.UserInfo.Username == "system:serviceaccount:kube-system:generic-garbage-collector" {
				reqUpdateByK8sGC = true
			}
		}

		if (ar.Request == nil || len(ar.Request.Object.Raw) == 0) && (reqOp != admissionv1beta1.Delete) {
			log.WithFields(log.Fields{"reqOp": reqOp}).Warn("disallow because of no request/raw data")
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}

		if ar.Request.Name == "" {
			req := ar.Request
			if req != nil && reqOp == admissionv1beta1.Delete && req.Name == "" {
				var secRulePartial v1.NvSecurityRulePartial
				if err := json.Unmarshal(req.OldObject.Raw, &secRulePartial); err == nil {
					req.Name = secRulePartial.GetName()
				} else {
					recordName := fmt.Sprintf("%s-%s-%s", req.Kind.Kind, req.Namespace, req.Name)
					msg := fmt.Sprintf("CRD request(%s %s) Error", recordName, reqOp)
					k8sResourceLog(share.CLUSEvCrdErrDetected, msg, []string{err.Error()})
				}
			}
		}

		var sizeErrMsg string
		if len(body) > cluster.KVValueSizeMax {
			crdRecord := share.CLUSCrdRecord{CrdRecord: &ar}
			value, err := json.Marshal(crdRecord)
			if err != nil {
				log.WithError(err).Warn("failed to marshal CRD record")
			}
			if len(value) >= cluster.KVValueSizeMax {
				zb := utils.GzipBytes(value)
				if len(zb) >= cluster.KVValueSizeMax {
					var name string
					if ar.Request != nil {
						name = ar.Request.Name
					}
					sizeErrMsg = fmt.Sprintf("CRD resource size(%d) is too big", len(body))
					log.WithFields(log.Fields{"name": name, "size": len(value), "compressed": len(zb)}).Error(sizeErrMsg)
				}
			}
		}

		if len(sizeErrMsg) == 0 && (reqOp == admissionv1beta1.Create || reqUpdateByK8sGC) {
			mdName := ""
			allowedNames := []string{}
			var secRulePartial v1.NvSecurityRulePartial
			req := ar.Request
			if err := json.Unmarshal(req.Object.Raw, &secRulePartial); err == nil {
				mdName = secRulePartial.GetName()
			}
			if reqOp == admissionv1beta1.Create {
				found := false
				switch req.Kind.Kind {
				case resource.NvAdmCtrlSecurityRuleKind:
					allowedNames = []string{share.ScopeLocal}
				case resource.NvVulnProfileSecurityRuleKind:
					allowedNames = []string{share.DefaultVulnerabilityProfileName}
				case resource.NvCompProfileSecurityRuleKind:
					allowedNames = []string{share.DefaultComplianceProfileName}
				}
				for _, allowedName := range allowedNames {
					if mdName == allowedName {
						found = true
						break
					}
				}
				if len(allowedNames) > 0 && !found {
					sizeErrMsg = fmt.Sprintf("CRD resource metadata name(%s) is not allowed", mdName)
				}
			} else if reqUpdateByK8sGC {
				if ts := secRulePartial.DeletionTimestamp; ts != nil && !ts.IsZero() {
					log.WithFields(log.Fields{"ignored": string(body)}).Debug()
					skipUpdateReqByK8sGC = true
				}
			}
		}

		var skip bool
		var allowed bool
		var resultMsg string
		var warnings []string
		if len(sizeErrMsg) > 0 {
			skip = true
			resultMsg = fmt.Sprintf("%s denied: %s", reqOp, sizeErrMsg)
		} else {
			allowed = true
			if reqOp != "DELETE" && reqOp != "CREATE" && reqOp != "UPDATE" {
				log.WithFields(log.Fields{"op": reqOp, "name": ar.Request.Name}).Debug("unsupported operation")
				skip = true
			} else {
				resultMsg = fmt.Sprintf("%s done", reqOp)
			}
			if skipUpdateReqByK8sGC {
				skip = true
			}
		}

		if !skip && reqOp != admissionv1beta1.Delete {
			if isForNvFedCR(ar.Request.Kind.Kind, ar.Request.Name) {
				resultMsg = fmt.Sprintf("%s denied: it is not supported to import federated %s policy %s through CRD",
					reqOp, ar.Request.Kind.Kind, ar.Request.Name)
				skip = true
				allowed = false
			}
		}

		if !skip && ar.Request.DryRun != nil && *ar.Request.DryRun {
			// The webhook is registered with sideEffects=NoneOnDryRun, so a
			// dry-run request must not be processed. It must not be denied
			// either: a real request that passed the synchronous checks above
			// is always allowed, with validation happening asynchronously after
			// admission. Answer what the real request would get and stop here.
			// kubectl shows Result.Message only on a denial, so the message
			// also goes out as a warning; otherwise "--dry-run=server" reports
			// nothing at all.
			skip = true
			resultMsg = fmt.Sprintf("%s allowed in dry-run, not processed", reqOp)
			warnings = []string{resultMsg}
		}

		if !skip {
			if ar.Request.Kind.Kind == resource.NvGroupDefKind {
				// realtime handling only for nvgroupdefinitions CR requests
				resultMsg, allowed = whsvr.crdServeNvGroupDef(&ar)
			} else {
				// Return the rest call early to prevent webhookvalidating timeout
				if !crdReqMgr.scheduleKvEnqueue(&ar) {
					allowed = false
					resultMsg = fmt.Sprintf("%s denied: too many requests received", reqOp)
				} else {
					ctx := r.Context()
					select {
					case <-ctx.Done():
						// if the request is cancelled(ex: press Ctrl+C when using kubectl), log it
						//=> what to do?
						log.WithFields(log.Fields{"op": reqOp, "name": ar.Request.Name, "error": ctx.Err()}).Info("request cancelled")
					default:
					}
				}
			}
		}

		admissionReview := admissionv1beta1.AdmissionReview{
			TypeMeta: metav1.TypeMeta{
				Kind:       resource.K8sKindAdmissionReview,
				APIVersion: resource.AdmissionK8sIoV1Beta1, // [2021/09/21] currently our webhook server only support k8s.io/api/admission/v1beta1
			},
			Response: &admissionv1beta1.AdmissionResponse{
				Allowed:  allowed,
				Result:   &metav1.Status{Message: resultMsg},
				UID:      ar.Request.UID,
				Warnings: warnings,
			},
		}
		resp, err := json.Marshal(admissionReview)
		if err != nil {
			log.WithFields(log.Fields{"error": err}).Error("can't encode response")
			http.Error(w, fmt.Sprintf("could not encode response: %v", err), http.StatusInternalServerError)
		} else {
			if _, err := w.Write(resp); err != nil {
				log.WithFields(log.Fields{"error": err}).Error("can't write response")
				http.Error(w, fmt.Sprintf("could not write response: %v", err), http.StatusInternalServerError)
			}
		}
	}
}

func (whsvr *WebhookServer) crdServeNvGroupDef(ar *admissionv1beta1.AdmissionReview) (string, bool) {
	var allowed bool
	var errMsg string

	req := ar.Request
	reqOp := req.Operation
	if req.Namespace != resource.NvAdmSvcNamespace {
		errMsg = fmt.Sprintf("nvgroupdefinitions custom resource is only supported in %s namespace", resource.NvAdmSvcNamespace)
	} else if reqOp == admissionv1beta1.Create || reqOp == admissionv1beta1.Update {
		var crdHandler nvCrdHandler

		kind := req.Kind.Kind
		crdHandler.Init("", importCallerK8s)
		crdHandler.mdName = req.Name
		if crdSecRule, err := resource.CreateNvCrdObject(req.Resource.Resource); crdSecRule != nil {
			if err = json.Unmarshal(req.Object.Raw, crdSecRule); err == nil {
				if grpDef, ok := crdSecRule.(*resource.NvGroupDefinition); ok {
					gName := grpDef.GetName()
					if isReservedNvGroupDefName(gName) || strings.HasPrefix(gName, api.FederalGroupPrefix) {
						errMsg = fmt.Sprintf("group %s cannot be defined by cr", grpDef.GetName())
					} else {
						_, _, errMsg, _, _, _ = crdHandler.crdSecRuleHandler(req, kind, "", crdSecRule, nil)
					}
				}
			} else {
				errMsg = fmt.Sprintf("json unmarshal failed(%s)", err.Error())
			}
		} else {
			errMsg = fmt.Sprintf("unsupported Kubernetes resource type (%v)", err)
		}
	} else if reqOp == admissionv1beta1.Delete {
		log.WithFields(log.Fields{"op": ar.Request.Name, "reqOp": reqOp}).Info()
	}
	if errMsg != "" {
		log.WithFields(log.Fields{"op": reqOp, "name": req.Name}).Error(errMsg)
		errMsg = fmt.Sprintf("Error: %s", errMsg)
	} else {
		allowed = true
	}

	return errMsg, allowed
}

// Serve method for Admission Control webhook server
func (whsvr *WebhookServer) crdserve(w http.ResponseWriter, r *http.Request) {

	var body []byte
	if r.Body != nil {
		if data, err := io.ReadAll(getDefaultReader(r.Body)); err == nil {
			body = data
		}
	}
	if len(body) == 0 {
		log.Error("empty body")
		http.Error(w, "empty body", http.StatusBadRequest)
		return
	}

	// verify the content type is accurate
	contentType := r.Header.Get("Content-Type")
	if contentType != "application/json" {
		log.WithFields(log.Fields{"contentType": contentType}).Error("unexpected header")
		http.Error(w, "invalid Content-Type, expect `application/json`", http.StatusUnsupportedMediaType)
		return
	}

	whsvr.crdserveK8s(w, r, body)
}

func CrdValidateRestServer(port uint, clientAuth, debug bool) {
	k8sWebhookRestServer(resource.NvCrdSvcName, port, clientAuth, debug)
}

func CrdValidateReqManager() {
	crdReqMgr = new(tCrdRequestsMgr)
	crdReqMgr.init(128)
	go crdReqMgr.crdQueueProc()
	go crdReqMgr.kvCrdEnqueueProc()
}
