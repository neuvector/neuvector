package main

// #include "../defs.h"
import "C"

import (
	"encoding/json"
	"fmt"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"

	"github.com/neuvector/neuvector/agent/dp"
	"github.com/neuvector/neuvector/share"
	"github.com/neuvector/neuvector/share/cluster"
	"github.com/neuvector/neuvector/share/container"
	"github.com/neuvector/neuvector/share/global"
	"github.com/neuvector/neuvector/share/system"
	"github.com/neuvector/neuvector/share/utils"
)

type threatLog struct {
	mac  net.HardwareAddr
	slog *share.CLUSThreatLog
}

var threatLogCache []*threatLog
var incidentLogCache []*share.CLUSIncidentLog
var connectionMap map[string]*dp.Connection = make(map[string]*dp.Connection)
var incidentMutex sync.Mutex
var threatMutex sync.Mutex
var connectionMutex sync.Mutex
var connsCache []*dp.ConnectionData
var connsCacheMutex sync.Mutex
var connsCacheDropped uint64 // low-priority connections dropped while connsCache was full
var auditLogCache []*share.CLUSAuditLog
var auditMutex sync.Mutex
var fqdnIpCache []*share.CLUSFqdnIp
var fqdnIpMutex sync.Mutex
var ipFqdnStorageCache map[string]string = make(map[string]string)
var ipFqdnStorageMutex sync.Mutex

const reportInterval uint32 = 5
const statsInterval uint32 = 5
const runStateInterval uint32 = 120
const runFastStateInterval uint32 = 20

var connectReportInterval uint32 = reportInterval
var reportTick uint32 = 0
var nextConnectReportTick uint32 = reportInterval

// /
const memoryRecyclePeriod uint32 = 10                       // minutes
const memoryCheckPeriod uint32 = 5                          // minutes
const memEnforcerMediumPeak uint64 = 3 * 512 * 1024 * 1024  // 1.5 GB
const memEnforcerTopPeak uint64 = 2 * memEnforcerMediumPeak // 3.0 GB
const memSafeGap uint64 = 64 * 1024 * 1024                  // 64 MB
var memStatsEnforcerResetMark uint64 = memEnforcerTopPeak - memSafeGap

func statsLoop(bPassiveContainerDetect bool) {
	statsTicker := time.Tick(time.Second * time.Duration(statsInterval))
	memStatsTicker := time.NewTicker(time.Minute * time.Duration(memoryRecyclePeriod))
	memCheckTicker := time.NewTicker(time.Minute * time.Duration(memoryCheckPeriod))

	agentEnv.memoryLimit = memEnforcerTopPeak
	if limit, err := global.SYS.GetContainerMemoryLimitUsage(agentEnv.cgroupMemory); err == nil && limit > 0 {
		agentEnv.memoryLimit = limit
	}
	agentEnv.snapshotMemStep = agentEnv.memoryLimit / 10
	memSnapshotMark := agentEnv.memoryLimit * 3 / 5          // 60% as starting point
	memStatsEnforcerResetMark = agentEnv.memoryLimit * 3 / 4 // 75% as starting point
	if agentEnv.autoProfileCapture > 1 {
		var mark uint64 = (uint64)(agentEnv.autoProfileCapture * 1024 * 1024) // into mega bytes
		memSnapshotMark = mark * 3 / 5
		agentEnv.snapshotMemStep = mark / 10
	}

	if agentEnv.autoProfileCapture > 0 {
		log.WithFields(log.Fields{"Step": agentEnv.snapshotMemStep, "Snapshot_At": memSnapshotMark}).Info("Memory Snapshots")
	} else {
		memCheckTicker.Stop()
	}
	if agentEnv.runWithController { // effective by the enforcer alone
		memStatsTicker.Stop()
	} else {
		log.WithFields(log.Fields{"Controlled_Limit": agentEnv.memoryLimit, "Controlled_At": memStatsEnforcerResetMark}).Info("Memory Resource")
		go func() {
			if err := global.SYS.MonitorMemoryPressureEvents(memStatsEnforcerResetMark, memoryPressureNotification); err != nil {
				log.WithFields(log.Fields{"error": err}).Error("Runtime: MonitorMemoryPressureEvents Failed")
			}
		}()
	}

	stateTimerInterval := runStateInterval
	if bPassiveContainerDetect {
		stateTimerInterval = runFastStateInterval
	}
	runStateTicker := time.Tick(time.Second * time.Duration(stateTimerInterval))

	for {
		select {
		case <-statsTicker:
			// Suppress error: called every 5 seconds in the stats loop
			system, err := global.SYS.GetHostCPUUsage()
			if err != nil {
				log.WithError(err).Debug("Failed to get host CPU usage")
			}
			gInfoRLock()
			updateAgentStats(system)
			updateContainerStats(system)
			gInfoRUnlock()
		case <-runStateTicker:
			// Check container periodically in case container removal event is missed.
			existing, stops := global.RT.ListContainerIDs()
			gInfoRLock()
			gone := gInfo.allContainers.Difference(existing)
			creates := existing.Difference(gInfo.allContainers)
			gInfoRUnlock()
			if stops != nil {
				// differentiate from active containers
				for id := range stops.Iter() {
					cid := id.(string)
					if _, ok := gInfoReadActiveContainer(cid); !ok {
						stops.Remove(cid)
					}
				}
			}

			if stops != nil {
				for id := range stops.Iter() {
					log.WithFields(log.Fields{"id": id.(string)}).Debug("Found stop container")
					task := ContainerTask{task: TASK_STOP_CONTAINER, id: id.(string)}
					ContainerTaskChan <- &task
				}
			}
			for id := range gone.Iter() {
				log.WithFields(log.Fields{"id": id.(string)}).Debug("Found non-existent container")
				task := ContainerTask{task: TASK_DEL_CONTAINER, id: id.(string)}
				ContainerTaskChan <- &task
			}
			for id := range creates.Iter() {
				log.WithFields(log.Fields{"id": id.(string)}).Debug("Found new container")
				task := ContainerTask{task: TASK_ADD_CONTAINER, id: id.(string)}
				ContainerTaskChan <- &task
			}
			gone.Clear()
			creates.Clear()
			gone, creates = nil, nil
		case <-memStatsTicker.C:
			if mStats, err := global.SYS.GetContainerMemoryStats(); err == nil && mStats.WorkingSet > memStatsEnforcerResetMark {
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				agentMem := m.TotalAlloc
				if mStats.WorkingSet > memEnforcerMediumPeak && ((mStats.WorkingSet - agentMem) > 2*agentMem) { // the gap is greater
					global.SYS.ReCalculateMemoryMetrics(memEnforcerMediumPeak)
				} else {
					global.SYS.ReCalculateMemoryMetrics(memStatsEnforcerResetMark)
				}
			}
		case <-memCheckTicker.C:
			if mStats, err := global.SYS.GetContainerMemoryStats(); err == nil && mStats.WorkingSet > memSnapshotMark {
				memorySnapshot(mStats.WorkingSet)
			}
		}
	}
}

// writeClusterRunning guards against overlapping writeCluster() runs. Each tick
// previously spawned a new goroutine unconditionally; if a run stalled (e.g. on a
// slow connection drain), goroutines and their retained connection data piled up
// without bound. Skip a tick when the previous run has not finished yet.
var writeClusterRunning atomic.Bool

func timerLoop() {
	ticker := time.Tick(time.Second * time.Duration(reportInterval))
	for {
		<-ticker
		if !writeClusterRunning.CompareAndSwap(false, true) {
			log.Warn("Previous writeCluster still running -- skip this tick")
			continue
		}
		go func() {
			defer writeClusterRunning.Store(false)
			writeCluster()
		}()
	}
}

func writeCluster() {
	reportTick += reportInterval

	putThreatLogs()
	putFqdnIps()
	updateConnection()
	putConnections()
	putIncidentLogs()
	putAuditLogs()
	reportLearnedProcess()
	evqueue.Flush()
}

func dpTaskCallback(task *dp.DPTask) {
	switch task.Task {
	case dp.DP_TASK_THREAT_LOG:
		threatMutex.Lock()
		threatLogCache = append(threatLogCache, &threatLog{mac: task.MAC, slog: task.SecLog})
		threatMutex.Unlock()
	case dp.DP_TASK_FQDN_IP:
		fqdnIpMutex.Lock()
		fqdnIpCache = append(fqdnIpCache, task.Fqdns)
		fqdnIpMutex.Unlock()
	case dp.DP_TASK_IP_FQDN_STORAGE_UPDATE:
		ipFqdnStorageMutex.Lock()
		ip := task.FqdnStorageUpdate.IP.String()
		name := task.FqdnStorageUpdate.Name
		ipFqdnStorageCache[ip] = name
		ipFqdnStorageMutex.Unlock()
	case dp.DP_TASK_IP_FQDN_STORAGE_RELEASE:
		ipFqdnStorageMutex.Lock()
		ip := task.FqdnStorageRelease.String()
		delete(ipFqdnStorageCache, ip)
		ipFqdnStorageMutex.Unlock()
	case dp.DP_TASK_CONNECTION:
		cacheConnections(task.Connects)
	case dp.DP_TASK_HOST_CONNECTION:
		updateHostConnection(task.Connects)
	case dp.DP_TASK_APPLICATION:
		ctask := ContainerTask{task: TASK_APP_UPDATE_FROM_DP, mac: task.MAC, apps: task.Apps}
		select {
		case ContainerTaskChan <- &ctask:
		default:
			log.WithFields(log.Fields{"len": len(ContainerTaskChan)}).Info("Container Task chan full")
		}
	}
}

func updateAgentStats(cpuSystem uint64) {
	var mem, cpu uint64 = 0, 0
	if agentEnv.cgroupMemory != "" {
		var err error
		// Suppress error: called every 5 seconds in the stats loop
		mem, err = global.SYS.GetContainerMemoryUsage(agentEnv.cgroupMemory)
		if err != nil {
			log.WithError(err).Debug("Failed to get agent memory usage")
		}
	}
	if agentEnv.cgroupCPUAcct != "" {
		var err error
		// Suppress error: called every 5 seconds in the stats loop
		cpu, err = global.SYS.GetContainerCPUUsage(agentEnv.cgroupCPUAcct)
		if err != nil {
			log.WithError(err).Debug("Failed to get agent CPU usage")
		}
	}
	system.UpdateStats(&gInfo.agentStats, mem, cpu, cpuSystem)
}

// with gInfoRLock held
func updateContainerStats(cpuSystem uint64) {
	for _, c := range gInfo.activeContainers {
		var mem, cpu uint64 = 0, 0
		if c.cgroupMemory != "" {
			var err error
			// Suppress error: called per-container every 5 seconds, can be high-frequency
			mem, err = global.SYS.GetContainerMemoryUsage(c.cgroupMemory)
			if err != nil {
				log.WithFields(log.Fields{"error": err, "cgroup": c.cgroupMemory}).Debug("Failed to get container memory usage")
			}
		}
		if c.cgroupCPUAcct != "" {
			var err error
			// Suppress error: called per-container every 5 seconds, can be high-frequency
			cpu, err = global.SYS.GetContainerCPUUsage(c.cgroupCPUAcct)
			if err != nil {
				log.WithFields(log.Fields{"error": err, "cgroup": c.cgroupCPUAcct}).Debug("Failed to get container CPU usage")
			}
		}
		system.UpdateStats(&c.stats, mem, cpu, cpuSystem)
	}
}

// -- fqdn->ips mapping

func putFqdnIps() {
	fqdnIpMutex.Lock()
	fqdnips := slices.Clone(fqdnIpCache)
	fqdnIpCache = fqdnIpCache[:0]
	fqdnIpMutex.Unlock()

	for _, fqdnip := range fqdnips {
		key := share.CLUSFqdnIpKey(Host.ID, fqdnip.FqdnName)
		value, err := json.Marshal(fqdnip)
		if err != nil {
			log.WithError(err).Warn("Failed to marshal fqdnip")
			continue
		}
		zb := utils.GzipBytes(value)
		log.WithFields(log.Fields{"key": key, "fqdnip": fqdnip}).Debug("Put fqdn ip")
		if err := cluster.PutBinary(key, zb); err != nil {
			log.WithFields(log.Fields{"error": err}).Error("Error in putting to cluster")
		}
	}
}

// -- threats

func putThreatLogs() {
	threatMutex.Lock()
	tmp := slices.Clone(threatLogCache)
	threatLogCache = threatLogCache[:0]
	threatMutex.Unlock()

	tlogs := make([]*share.CLUSThreatLog, 0)
	for _, tl := range tmp {
		if c := getContainerByMAC(tl.mac); c != nil {
			tl.slog.HostID = Host.ID
			tl.slog.HostName = Host.Name
			tl.slog.AgentID = Agent.ID
			tl.slog.AgentName = Agent.Name
			tl.slog.WorkloadID = c.id
			tl.slog.WorkloadName = c.name
			if tl.slog.PktIngress {
				tl.slog.LocalPeer = isLocalHostIP(tl.slog.SrcIP)
			} else {
				tl.slog.LocalPeer = isLocalHostIP(tl.slog.DstIP)
			}
			tlogs = append(tlogs, tl.slog)
		}
	}

	if len(tlogs) > 0 {
		key := share.CLUSThreatLogKey(Host.ID, Agent.ID)
		value, err := json.Marshal(tlogs)
		if err != nil {
			log.WithError(err).Warn("Failed to marshal threat logs")
			return
		}
		zb := utils.GzipBytes(value)
		log.WithFields(log.Fields{"key": key}).Debug("Put threat log")
		if err := cluster.PutBinary(key, zb); err != nil {
			log.WithFields(log.Fields{"error": err}).Error("Error in putting to cluster")
		}
	}
}

// -- incidents
func putIncidentLogs() {
	incidentMutex.Lock()
	tmp := slices.Clone(incidentLogCache)
	incidentLogCache = incidentLogCache[:0]
	incidentMutex.Unlock()

	if len(tmp) > 0 {
		key := share.CLUSIncidentLogKey(Host.ID, Agent.ID)
		value, err := json.Marshal(tmp)
		if err != nil {
			log.WithError(err).Warn("Failed to marshal incident logs")
			return
		}
		zb := utils.GzipBytes(value)
		log.WithFields(log.Fields{"key": key, "len": len(tmp)}).Debug("Put incident log")
		if err := cluster.PutBinary(key, zb); err != nil {
			log.WithFields(log.Fields{"error": err}).Error("Error in putting to cluster")
		}
	}
}

// -- audit
func putAuditLogs() {
	auditMutex.Lock()
	tmp := slices.Clone(auditLogCache)
	auditLogCache = auditLogCache[:0]
	auditMutex.Unlock()

	if len(tmp) > 0 {
		key := share.CLUSAuditLogKey(Host.ID, Agent.ID)
		value, err := json.Marshal(tmp)
		if err != nil {
			log.WithError(err).Warn("failed to marshal audit log")
		}
		zb := utils.GzipBytes(value)
		log.WithFields(log.Fields{"key": key, "len": len(tmp)}).Debug("Put audit log")
		if err := cluster.PutBinary(key, zb); err != nil {
			log.WithFields(log.Fields{"error": err}).Error("Error in putting to cluster")
		}
	}
}

// -- connections

const connectionMapMax int = 2048 * 16

// connsCache is the unbounded ingestion queue between dp (dpMsgConnection) and
// updateConnection(). Cap it so a burst of new connections (e.g. a DNS flood)
// cannot grow it without limit while the drain is slow. Low-priority connections
// are dropped first once connsCacheMax is reached; high-priority ones (see
// connIsHighPriority) are kept up to a hard ceiling so they still get reported.
const connsCacheMax int = connectionMapMax * 8
const connsCacheHardMax int = connsCacheMax * 2

// connIsHighPriority reports whether a connection must be reported even under
// load. Low-priority (OPEN/ALLOW/CHECK_*) connections are dropped first; a
// connection is kept when it is:
//   - LEARN so it can be learned into policy, or VIOLATE/DENY so violations
//     are not lost;
//   - a DNS-tunnel candidate: dp sets ClientPort only for large DNS/UDP
//     sessions (ClientBytes > threshold), the ones fed to CheckDNSTunneling,
//     so dropping them would defeat tunnel detection under load;
//   - already carrying a dp-detected threat (Severity/ThreatID set), which
//     must not be silently dropped regardless of its policy action.
func connIsHighPriority(conn *dp.Connection) bool {
	if conn.PolicyAction > C.DP_POLICY_ACTION_CHECK_APP ||
		conn.PolicyAction == C.DP_POLICY_ACTION_LEARN {
		return true
	}
	if conn.ClientPort != 0 {
		return true
	}
	if conn.Severity > 0 || conn.ThreatID != 0 {
		return true
	}
	return false
}

// cacheConnections appends dp connection reports to connsCache with a bound.
// Once connsCacheMax is reached, only high-priority connections are kept (up to
// connsCacheHardMax); everything else is counted in connsCacheDropped so the
// queue cannot grow without limit when updateConnection() falls behind.
func cacheConnections(conns []*dp.ConnectionData) {
	connsCacheMutex.Lock()
	defer connsCacheMutex.Unlock()
	for _, cd := range conns {
		if len(connsCache) < connsCacheMax ||
			(connIsHighPriority(cd.Conn) && len(connsCache) < connsCacheHardMax) {
			connsCache = append(connsCache, cd)
		} else {
			connsCacheDropped++
		}
	}
}

// drainConnsCache takes ownership of the current connsCache contents and resets
// it to nil (releasing the backing array to the GC rather than retaining its
// peak capacity), returning the drained connections and the dropped count.
func drainConnsCache() ([]*dp.ConnectionData, uint64) {
	connsCacheMutex.Lock()
	defer connsCacheMutex.Unlock()
	conns := connsCache
	connsCache = nil
	dropped := connsCacheDropped
	connsCacheDropped = 0
	return conns, dropped
}

func keyTCPUDPConnection(conn *dp.Connection) string {
	return fmt.Sprintf("%v-%v-%v-%v-%v-%v-%v",
		conn.ClientIP, conn.ServerIP, conn.ServerPort, conn.IPProto, conn.Ingress, conn.PolicyId, conn.Application)
}

func keyOtherConnection(conn *dp.Connection) string {
	return fmt.Sprintf("%v-%v-%v-%v-%v",
		conn.ClientIP, conn.ServerIP, conn.Ingress, conn.PolicyId, conn.Application)
}

func updateConnection() {
	conns, dropped := drainConnsCache()

	if dropped > 0 {
		connLog.WithFields(log.Fields{"dropped": dropped, "processing": len(conns)}).
			Warn("connsCache full -- dropped low-priority connections")
	}

	for _, data := range conns {
		conn := data.Conn
		//dp will set clientport if the dns session is too large
		if c := getContainerByMAC(data.EPMAC); c != nil {
			conn.AgentID = Agent.ID
			conn.HostID = Host.ID
			if conn.ClientPort != 0 {
				var cport share.CLUSProtoPort
				if conn.Ingress {
					cport = share.CLUSProtoPort{
						Port:    conn.ServerPort,
						IPProto: conn.IPProto,
					}
				} else {
					cport = share.CLUSProtoPort{
						Port:    conn.ClientPort,
						IPProto: conn.IPProto,
					}
				}
				ids := []string{c.id}

				// get the child container too
				gInfoRLock()
				for id, con := range gInfo.activeContainers {
					if _, parent := getSharedContainerWithLock(con.info); parent != nil && parent.id == c.id {
						ids = append(ids, id)
					}
				}
				gInfoRUnlock()

				if found := prober.CheckDNSTunneling(ids, cport, conn.ClientIP,
					conn.ServerIP, conn.ClientPort, conn.ServerPort); found {
					conn.Severity = C.THRT_SEVERITY_CRITICAL
					conn.ThreatID = C.THRT_ID_DNS_TUNNELING
				}
			}
			updateConnectionMap(conn, data.EPMAC, c.id)
		}
	}
}

func updateSidecarConnection(conn *dp.Connection, id string) {
	if c, ok := gInfoReadActiveContainer(id); ok {
		for podID := range c.pods.Iter() {
			if pod, ok := gInfoReadActiveContainer(podID.(string)); ok {
				if pod.info.Sidecar {
					if conn.Ingress {
						conn.ClientWL = podID.(string)
					} else {
						conn.ServerWL = podID.(string)
					}
					for port := range pod.appMap {
						if conn.ServerPort == port.Port && conn.IPProto == port.IPProto {
							conn.ToSidecar = true
						}
					}
					break
				}
			}
		}
	}
}

func realSameConn(entry *dp.Connection, proxyMeshMac bool) bool {
	if !proxyMeshMac {
		if entry.Network != share.NetworkProxyMesh {
			return true
		}
	} else {
		if entry.Network == share.NetworkProxyMesh {
			return true
		}
	}
	return false
}

func updateConnectionMap(conn *dp.Connection, EPMAC net.HardwareAddr, id string) {
	connectionMutex.Lock()
	defer connectionMutex.Unlock()

	var key string
	if conn.IPProto == syscall.IPPROTO_TCP || conn.IPProto == syscall.IPPROTO_UDP {
		key = keyTCPUDPConnection(conn)
	} else {
		key = keyOtherConnection(conn)
	}

	var proxyMeshMac bool = false
	if strings.Contains(EPMAC.String(), container.KubeProxyMeshLoMacPrefix) {
		proxyMeshMac = true
	}

	/*
	 * With service mesh, egress connection on eth0 and lo i/f can collide,
	 * we add additional check to prevent collision from happening.
	 */
	if entry, exist := connectionMap[key]; exist && realSameConn(entry, proxyMeshMac) {
		entry.Bytes += conn.Bytes
		entry.Sessions += conn.Sessions
		entry.Violates += conn.Violates
		if entry.LastSeenAt <= conn.LastSeenAt {
			entry.LastSeenAt = conn.LastSeenAt
			entry.PolicyAction = conn.PolicyAction
			entry.PolicyId = conn.PolicyId
		}
		if entry.Severity < conn.Severity {
			entry.Severity = conn.Severity
			entry.ThreatID = conn.ThreatID
		}

		connLog.WithFields(log.Fields{"connection": entry, "mac": EPMAC.String()}).Debug("")
	} else if len(connectionMap) < connectionMapMax || conn.PolicyAction > C.DP_POLICY_ACTION_CHECK_APP || conn.PolicyAction == C.DP_POLICY_ACTION_LEARN {
		if conn.Ingress {
			conn.ServerWL = id
			conn.Scope, conn.Network = getIPAddrScope(EPMAC, conn.ServerIP)
			conn.LocalPeer = isLocalHostIP(conn.ClientIP)
		} else {
			conn.ClientWL = id
			conn.Scope, conn.Network = getIPAddrScope(EPMAC, conn.ClientIP)
			conn.LocalPeer = isLocalHostIP(conn.ServerIP)
		}
		if proxyMeshMac {
			conn.Network = share.NetworkProxyMesh
			updateSidecarConnection(conn, id)
		}
		connectionMap[key] = conn

		connLog.WithFields(log.Fields{"connection": conn, "mac": EPMAC.String()}).Debug("")
	} else {
		log.WithFields(log.Fields{
			"conn": *conn, "len": len(connectionMap),
		}).Info("Connection map full -- drop")
	}
}

func updateHostConnection(conns []*dp.ConnectionData) {
	if gInfo.disableNetPolicy {
		return
	}
	for _, data := range conns {
		conn := data.Conn

		var id *string
		if conn.Ingress {
			id = &conn.ServerWL
		} else {
			id = &conn.ClientWL
		}

		// To be consistent with non-host-mode platform container, ignore the connection report
		c, ok := gInfoReadActiveContainer(*id)
		if !ok {
			continue
		} else if c.parentNS != "" {
			*id = c.parentNS
			if c, ok = gInfoReadActiveContainer(*id); !ok {
				log.WithFields(log.Fields{
					"wlID": *id,
				}).Error("cannot find parent container")
				continue
			}
		}
		if c.pid != 0 && !c.hasDatapath {
			continue
		}

		conn.AgentID = Agent.ID
		conn.HostID = Host.ID
		conn.Scope = share.CLUSIPAddrScopeLocalhost

		var key string
		if conn.IPProto == syscall.IPPROTO_TCP || conn.IPProto == syscall.IPPROTO_UDP {
			key = keyTCPUDPConnection(conn)
		} else {
			key = keyOtherConnection(conn)
		}

		connectionMutex.Lock()
		if entry, ok := connectionMap[key]; ok {
			entry.Bytes += conn.Bytes
			entry.Sessions += conn.Sessions
			entry.Violates += conn.Violates
			if entry.LastSeenAt <= conn.LastSeenAt {
				entry.LastSeenAt = conn.LastSeenAt
				entry.PolicyAction = conn.PolicyAction
				entry.PolicyId = conn.PolicyId
			}

			connLog.WithFields(log.Fields{"connection": conn}).Debug("")
		} else if len(connectionMap) < connectionMapMax {
			connectionMap[key] = conn
			connLog.WithFields(log.Fields{"connection": conn}).Debug("")
		} else {
			connLog.WithFields(log.Fields{
				"conn": conn, "len": len(connectionMap),
			}).Info("Connection map full -- drop")
		}
		connectionMutex.Unlock()
	}
}

// Max number of entries to transmit at one time.
const connectionListMax int = 2048 * 4

func conn2CLUS(c *dp.Connection) *share.CLUSConnection {
	fqdn := ""
	ipFqdnStorageMutex.Lock()
	if c.ExternalPeer && len(ipFqdnStorageCache) > 0 {
		if name, ok := ipFqdnStorageCache[net.IP(c.ServerIP).String()]; ok {
			fqdn = name
		}
	}
	ipFqdnStorageMutex.Unlock()

	return &share.CLUSConnection{
		AgentID:      c.AgentID,
		HostID:       c.HostID,
		ClientWL:     c.ClientWL,
		ServerWL:     c.ServerWL,
		ClientIP:     c.ClientIP,
		ServerIP:     c.ServerIP,
		Scope:        c.Scope,
		Network:      c.Network,
		ClientPort:   uint32(c.ClientPort),
		ServerPort:   uint32(c.ServerPort),
		IPProto:      uint32(c.IPProto),
		Application:  c.Application,
		Bytes:        c.Bytes,
		Sessions:     c.Sessions,
		FirstSeenAt:  c.FirstSeenAt,
		LastSeenAt:   c.LastSeenAt,
		ThreatID:     c.ThreatID,
		Severity:     uint32(c.Severity),
		PolicyAction: uint32(c.PolicyAction),
		Ingress:      c.Ingress,
		ExternalPeer: c.ExternalPeer,
		LocalPeer:    c.LocalPeer,
		PolicyId:     c.PolicyId,
		Violates:     c.Violates,
		LogUID:       uuid.New().String(),
		Xff:          c.Xff,
		SvcExtIP:     c.SvcExtIP,
		ToSidecar:    c.ToSidecar,
		MeshToSvr:    c.MeshToSvr,
		LinkLocal:    c.LinkLocal,
		TmpOpen:      c.TmpOpen,
		UwlIp:        c.UwlIp,
		FQDN:         fqdn,
		EpSessCurIn:  c.EpSessCurIn,
		EpSessIn12:   c.EpSessIn12,
		EpByteIn12:   c.EpByteIn12,
		Nbe:          c.Nbe,
		NbeSns:       c.NbeSns,
	}
}

func putConnections() {
	var list []*dp.Connection
	var keys []string

	if reportTick < nextConnectReportTick {
		return
	}

	connectionMutex.Lock()
	for key, conn := range connectionMap {
		list = append(list, conn)
		keys = append(keys, key)
		delete(connectionMap, key)

		if len(list) == connectionListMax {
			break
		}
	}
	connectionMutex.Unlock()

	if len(list) > 0 {
		conns := make([]*share.CLUSConnection, len(list))
		for i, c := range list {
			conns[i] = conn2CLUS(c)
		}

		resp, err := sendConnections(conns)
		if err != nil {
			connLog.WithFields(log.Fields{"error": err}).Error("Failed to send connections")
		}

		if (resp != nil && resp.Action == share.ReportRespAction_Resend) || err != nil {
			var keep int
			connectionMutex.Lock()
			if len(connectionMap)+len(list) <= connectionMapMax {
				keep = len(list)
				for i, conn := range list[:keep] {
					connectionMap[keys[i]] = conn
				}
			} else {
				// Always add high-priority connections (LEARN, VIOLATE, DENY)
				keep = 0
				highPriorityConnAdded := make(map[int]bool)

				for i, conn := range list {
					if conn.PolicyAction == C.DP_POLICY_ACTION_LEARN ||
						conn.PolicyAction == C.DP_POLICY_ACTION_VIOLATE ||
						conn.PolicyAction == C.DP_POLICY_ACTION_DENY {
						connectionMap[keys[i]] = conn
						keep++
						highPriorityConnAdded[i] = true
					}
				}

				// Add remaining connections up to the limit (only if there's space)
				if len(connectionMap) < connectionMapMax {
					remaining := connectionMapMax - len(connectionMap)
					for i, conn := range list {
						if !highPriorityConnAdded[i] && remaining > 0 {
							connectionMap[keys[i]] = conn
							keep++
							remaining--
						}
					}
				}

				if keep < len(list) {
					log.WithFields(log.Fields{"drops": len(list) - keep}).Info("Connection map full -- drop")
				}
			}
			connectionMutex.Unlock()
		}
		if resp != nil && resp.ReportInterval != 0 && connectReportInterval != resp.ReportInterval {
			connLog.WithFields(log.Fields{"interval": resp.ReportInterval}).Debug("report interval changed")
			connectReportInterval = resp.ReportInterval
		}
	}

	nextConnectReportTick += connectReportInterval
}
