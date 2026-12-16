package probe

import (
	"encoding/json"
	"io"
	"math"
	"os"
	"testing"
	"time"

	"github.com/neuvector/neuvector/share"
	"github.com/neuvector/neuvector/share/container"
	"github.com/neuvector/neuvector/share/global"
	"github.com/neuvector/neuvector/share/osutil"
	"github.com/neuvector/neuvector/share/scan/secrets"
	"github.com/neuvector/neuvector/share/system"
	"github.com/neuvector/neuvector/share/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// a fake runtime driver
type dummyRTDriver struct {
	cmd string
}

func (d *dummyRTDriver) IsRuntimeProcess(proc string, cmds []string) bool {
	return proc == d.cmd
}

func (d *dummyRTDriver) String() string { return "mockRtDriver" }
func (d *dummyRTDriver) MonitorEvent(cb container.EventCallback, cpath bool) error {
	return container.ErrMethodNotSupported
}
func (d *dummyRTDriver) StopMonitorEvent()                 {}
func (d *dummyRTDriver) GetHost() (*share.CLUSHost, error) { return nil, nil }
func (d *dummyRTDriver) GetSelfID() string {
	return "a361929b15729277ed89f11da44b0882e82fe9cc9587f1f5f8ebed49802f8834"
}
func (d *dummyRTDriver) GetDevice(id string) (*share.CLUSDevice, *container.ContainerMetaExtra, error) {
	return nil, nil, nil
}
func (d *dummyRTDriver) GetContainer(id string) (*container.ContainerMetaExtra, error) {
	return nil, nil
}
func (d *dummyRTDriver) ListContainers(runningOnly bool) ([]*container.ContainerMeta, error) {
	return nil, nil
}
func (d *dummyRTDriver) ListContainerIDs() (utils.Set, utils.Set) { return nil, nil }
func (d *dummyRTDriver) GetImageHistory(name string) ([]*container.ImageHistory, error) {
	return nil, nil
}
func (d *dummyRTDriver) GetImage(name string) (*container.ImageMeta, error) { return nil, nil }
func (d *dummyRTDriver) GetImageFile(id string) (io.ReadCloser, error)      { return nil, nil }
func (d *dummyRTDriver) GetNetworkEndpoint(netName, container, epName string) (*container.NetworkEndpoint, error) {
	return nil, nil
}
func (d *dummyRTDriver) ListNetworks() (map[string]*container.Network, error) { return nil, nil }
func (d *dummyRTDriver) GetParent(meta *container.ContainerMetaExtra, pidMap map[int]string) (bool, string) {
	return false, ""
}
func (d *dummyRTDriver) IsDaemonProcess(proc string, cmds []string) bool { return false }
func (d *dummyRTDriver) GetProxy() (string, string, string)              { return "", "", "" }
func (d *dummyRTDriver) GetDefaultRegistries() []string                  { return nil }
func (d *dummyRTDriver) GetStorageDriver() string                        { return "" }
func (d *dummyRTDriver) GetService(id string) (*container.Service, error) {
	return nil, container.ErrMethodNotSupported
}
func (d *dummyRTDriver) ListServices() ([]*container.Service, error) {
	return make([]*container.Service, 0), nil
}

/***************************  Basic idea:
	Host-only:

	echo $SHELL
	==> /bin/bash (not relaible because the script can assigne its shell command, like: "#!/bin/sh")

	Common (posix, unix) shell commands on modern Linux systems:
		/bin/ash
		/bin/dash
		/bin/bash
		/bin/sh
		/bin/csh

	## Matching 3 Criteria to exclude it from "learned" as an implicit whitelist entry (allowed).
	(1) Shell command-line from "/proc/<pid>/cmdline":
		(shell) (script)
		For example: "/bin/bash psloop.sh"
	(2) Exe Path: from "/proc/<pid>/exe":
		(Shell)
		For example: "/bin/bash"
	(3) Process name: from "/proc/<pid>/status" or "/proc/<pid>/comm"
		(script)
		For example: "psloop.sh"

	## Found two types of false-negative cases, but they are no-harm contributed to the excessive rules, for examples:
	(1) >> bash psloop.sh
		cmd=[bash psloop.sh ] name=bash path=/bin/bash
		It will be recorded as {"bash", "/bin/bash"}
	(2) >> sh psloops.sh
		cmd=[sh psloop.sh ] name=sh path=/bin/dash
		It will be recorded as {"sh", "/bin/dash"}
***************************/

func TestIsShellSCript(t *testing.T) {
	apps := map[uint32]*procInternal{
		// non-shell-script
		1: {name: "name", path: "path", cmds: []string{"name", "param"}},
		2: {name: "name", path: "/bin/bash", cmds: []string{"/bin/bash", "param"}},
		3: {name: "name", path: "/bin/bash", cmds: []string{"name"}},
		4: {name: "name", path: "/bin/bash", cmds: []string{"anotherName"}},
		5: {name: "bash", path: "/bin/bash", cmds: []string{"bash"}},
		6: {name: "cp", path: "/bin/busybox", cmds: []string{"cp"}},
		7: {name: "cp", path: "/bin/busybox", cmds: []string{"/bin/busybox cp"}},

		11: {name: "scxuPiwXl", path: "/usr/bin/bash", cmds: []string{"/usr/bin/ps", "server=$1", "if [ `systemctl list-unit-files | grep -i \"atomic-openshift-master-api.service\" | wc -l` -gt 0 ]", "then /etc/opt/microsoft/scx/conf/tmpdir/scxuPiwXl", "ocpmaster5102.rbgooe.at"}},
		12: {name: "scxuPiwXl", path: "/usr/local/bin/bash", cmds: []string{"/usr/bin/ls", "server=$1", "if [ `systemctl list-unit-files | grep -i \"atomic-openshift-master-api.service\" | wc -l` -gt 0 ]", "then /etc/opt/microsoft/scx/conf/tmpdir/scxuPiwXl", "ocpmaster5102.rbgooe.at"}},

		// no-harm: false-negative
		50: {name: "bash", path: "/bin/bash", cmds: []string{"/bin/bash", "psloop.sh"}},
		51: {name: "dash", path: "/bin/dash", cmds: []string{"/bin/bash", "psloop.sh"}},

		// above: identified as not-shell-script
		// ------------------------------------------------------------------------------
		// below: shell scripts

		100: {name: "psloop.sh", path: "/bin/bash", cmds: []string{"/bin/bash", "psloop.sh"}},
		101: {name: "psloop.sh", path: "/bin/bash", cmds: []string{"/bin/sh", "psloop.sh"}},
		102: {name: "name", path: "/bin/bash", cmds: []string{"/bin/bash", "name"}},
		103: {name: "name", path: "/bin/dash", cmds: []string{"/bin/sh", "name"}},
		104: {name: "1.sh", path: "/bin/dash", cmds: []string{"/bin/sh", "1.sh"}},

		// possible sample combinations from "Microsoft System Center - Operations Manager"
		110: {name: "scxuPiwXl", path: "/bin/bash", cmds: []string{"/bin/bash", "server=$1 if [ `systemctl list-unit-files | grep -i \"atomic-openshift-master-api.service\" | wc -l` -gt 0 ] then /etc/opt/microsoft/scx/conf/tmpdir/scxuPiwXl ocpmaster5102.rbgooe.at"}},
		111: {name: "scxuPiwXl", path: "/bin/bash", cmds: []string{"/bin/bash", "server=$1", "if [ `systemctl list-unit-files | grep -i \"atomic-openshift-master-api.service\" | wc -l` -gt 0 ] then /etc/opt/microsoft/scx/conf/tmpdir/scxuPiwXl ocpmaster5102.rbgooe.at"}},
		112: {name: "scxuPiwXl", path: "/bin/bash", cmds: []string{"/bin/bash", "server=$1", "if [ `systemctl list-unit-files | grep -i \"atomic-openshift-master-api.service\" | wc -l` -gt 0 ]", "then /etc/opt/microsoft/scx/conf/tmpdir/scxuPiwXl ocpmaster5102.rbgooe.at"}},
		113: {name: "scxuPiwXl", path: "/bin/bash", cmds: []string{"/bin/bash", "server=$1", "if [ `systemctl list-unit-files | grep -i \"atomic-openshift-master-api.service\" | wc -l` -gt 0 ]", "then", "/etc/opt/microsoft/scx/conf/tmpdir/scxuPiwXl ocpmaster5102.rbgooe.at"}},
		114: {name: "scxuPiwXl", path: "/bin/bash", cmds: []string{"/bin/bash", "server=$1", "if [ `systemctl list-unit-files | grep -i \"atomic-openshift-master-api.service\" | wc -l` -gt 0 ]", "then /etc/opt/microsoft/scx/conf/tmpdir/scxuPiwXl", "ocpmaster5102.rbgooe.at"}},
		115: {name: "scxuPiwXl", path: "/usr/bin/bash", cmds: []string{"/usr/bin/bash", "server=$1", "if [ `systemctl list-unit-files | grep -i \"atomic-openshift-master-api.service\" | wc -l` -gt 0 ]", "then /etc/opt/microsoft/scx/conf/tmpdir/scxuPiwXl", "ocpmaster5102.rbgooe.at"}},
		116: {name: "scxuPiwXl", path: "/usr/local/bin/bash", cmds: []string{"/usr/bin/bash", "server=$1", "if [ `systemctl list-unit-files | grep -i \"atomic-openshift-master-api.service\" | wc -l` -gt 0 ]", "then /etc/opt/microsoft/scx/conf/tmpdir/scxuPiwXl", "ocpmaster5102.rbgooe.at"}},
	}

	p := &Probe{}
	cid := "" // host
	for k, v := range apps {
		res := p.isShellScript(cid, v)
		if k < 100 {
			if res == 1 {
				t.Errorf("Error[%v]: not a script: %v\n", k, v)
			}
		} else {
			if res == 0 {
				t.Errorf("Error[%v]: is a script: %v\n", k, v)
			}
		}
	}
}

/*
"ip":

	Show / manipulate routing, devices, policy routing and tunnels

ip [ OPTIONS ] OBJECT { COMMAND | help }
ip link set DEVICE { up | down | arp { on | off } | ......
ip link show [ DEVICE ]
ip address { add | del } IFADDR dev STRING
ip address { show | flush } [ dev STRING ] [ scope SCOPE-ID ] [ to PREFIX ] [ FLAG-LIST ] [ label PATTERN ]
ip addrlabel { add | del } prefix PREFIX [ dev DEV ] [ label NUMBER ]
ip addrlabel { list | flush }
ip route get ADDRESS [ from ADDRESS iif STRING ] [ oif STRING ] [ tos TOS ]
ip route { add | del | change | append | replace | monitor } ROUTE
ip rule [ list | add | del | flush ] SELECTOR ACTION
ip tunnel { add | change | del | show | prl } [ NAME ] [ mode MODE ] [ remote ADDR ]
ip maddr [ add | del ] MULTIADDR dev STRING
ip neighbour { add | del | change | replace } { ADDR [ lladdr LLADDR ]
ip maddr [ add | del ] MULTIADDR dev STRING
ip xfrm state { add | update } ID [ XFRM_OPT ] [ mode MODE ] [ reqid REQID ] [ seq SEQ ] [ replay-window SIZE ]
ip monitor [ all | LISTofOBJECTS ]   ???
*/
func TestIpRuntimeReadOnlyCmd(t *testing.T) {
	apps := map[uint32]*procInternal{
		// positive
		1: {cmds: []string{"ip", "-a", "-o", "link"}},
		2: {cmds: []string{"ip", "address"}},
		3: {cmds: []string{"ip", "address", "show"}},
		4: {cmds: []string{"ip", "route", "get", "google.com"}},
		5: {cmds: []string{"ip", "rule", "list", "selector"}},

		// negative
		10: {cmds: []string{"cip", "address"}}, // wrong exec
		11: {cmds: []string{"ip", "address", "flush", "eth1"}},
		12: {cmds: []string{"ip", "route", "change", "toAbcRoute"}},
		13: {cmds: []string{"ip", "route", "replace", "toAbcRoute"}},
		14: {cmds: []string{"ip", "rule", "add", "selector"}},
		15: {cmds: []string{"ip", "tunnel", "del", "myTunnel", "127.0.0.1"}},
		16: {cmds: []string{"ip", "link", "set", "eth4", "down"}},
		17: {cmds: []string{"ip", "link", "truncate", "eth4", "down"}}, // unknown operator
		18: {cmds: []string{"ip", "link", "eth4", "down"}},             // missing object
	}

	p := &Probe{}
	for k, v := range apps {
		res := p.isAllowIpRuntimeCommand(v.cmds)
		if k < 10 {
			if !res {
				t.Errorf("Error[%v]: positive: %v\n", k, v.cmds)
			}
		} else {
			if res {
				t.Errorf("Error[%v]: negative: %v\n", k, v.cmds)
			}
		}
	}
}

func TestAzureCniCmd(t *testing.T) {
	apps := map[uint32]*procInternal{
		// positive
		1: {name: "azure-vnet", pname: "runc", path: "/opt/cni/bin/azure-vnet"},
		2: {name: "uptime", pname: "azure-vnet", ppath: "/opt/cni/bin/azure-vnet"},
		3: {name: "tuning", pname: "azure-vnet", ppath: "/opt/cni/bin/azure-vnet", path: "/opt/cni/bin/tuning"},

		// negative
		10: {name: "azure-vnet", pname: "bash", path: "/opt/cni/bin/azure-vnet"},
		11: {name: "NotUptime", pname: "azure-vnet", ppath: "/opt/cni/bin/azure-vnet"},
		12: {name: "tuning", pname: "azure-vnet", ppath: "/opt/cni/bin/attack/azure-vnet", path: "/opt/cni/bin/tuningX"},
	}

	global.RT = &dummyRTDriver{cmd: "runc"}
	p := &Probe{bKubePlatform: true, agentPid: 100}
	for k, v := range apps {
		res := p.isProcessException(v, share.GroupNVProtect, "1234567890", true, false)
		if k < 10 {
			if !res {
				t.Errorf("Error[%v]: positive: %v\n", k, v)
			}
		} else {
			if res {
				t.Errorf("Error[%v]: negative: %v\n", k, v)
			}
		}
	}
}

// TestHandleProcForkSidInheritance verifies the session-id assignment in
// handleProcFork:
//   - an already-exited child (GetSessionId returns 0/ESRCH) inherits its
//     parent's session, keeping sid valid for tool-process recognition of the
//     short-lived CIS-benchmark descendants;
//   - a still-live child keeps its own /proc session and is NEVER overwritten by
//     the parent's - so a user workload that called setsid() reports the correct
//     new session;
//   - with no parent in the map, the child's own /proc session is used.
func TestHandleProcForkSidInheritance(t *testing.T) {
	global.RT = &dummyRTDriver{cmd: "runc"}
	global.SYS = system.NewSystemTools()

	// bogus parent session, deliberately not equal to any live process's real
	// session id so the "live child" case can prove no inheritance happened.
	const parentSid = 4242
	selfSid := osutil.GetSessionId(os.Getpid())
	require.NotEqual(t, parentSid, selfSid, "test precondition: parentSid must differ from the live session")

	cases := []struct {
		name        string
		parentInMap bool
		childLive   bool
		wantSid     int
	}{
		{
			// exited child: /proc read yields 0, so it inherits the parent's sid.
			name:        "exited child inherits parent sid",
			parentInMap: true,
			childLive:   false,
			wantSid:     parentSid,
		},
		{
			// live child (e.g. one that called setsid): keeps its own session,
			// must not be overwritten by the parent's sid.
			name:        "live child keeps its own sid",
			parentInMap: true,
			childLive:   true,
			wantSid:     selfSid,
		},
		{
			// no parent to inherit from: fall back to the child's /proc session.
			name:        "no parent falls back to proc",
			parentInMap: false,
			childLive:   true,
			wantSid:     selfSid,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := &Probe{
				pidProcMap:      make(map[int]*procInternal),
				pidContainerMap: make(map[int]*procContainer),
				containerMap:    make(map[string]*procContainer),
				inspectProcess:  utils.NewSet(),
			}

			parentPid := 5000
			childPid := 5001 // non-existent -> GetSessionId returns 0
			if c.childLive {
				childPid = os.Getpid() // live -> GetSessionId returns selfSid
			}
			if !c.parentInMap {
				parentPid = 999999 // absent from pidProcMap
			} else {
				p.pidProcMap[parentPid] = &procInternal{
					pid:  parentPid,
					ppid: 1,
					sid:  parentSid,
					name: "sh",
					path: "/bin/sh",
					user: "root",
				}
			}

			p.handleProcFork(childPid, parentPid, "grep")

			child, ok := p.pidProcMap[childPid]
			require.True(t, ok, "forked child should be recorded in pidProcMap")
			assert.Equal(t, c.wantSid, child.sid)
		})
	}
}

// The uid-change check updates a process record that the netlink handler reads under procMux.
// Run with -race: the detector reports the race if the check writes the record without the lock.
func TestUidChangeCheckRace(t *testing.T) {
	global.RT = &dummyRTDriver{cmd: "runc"}
	global.SYS = system.NewSystemTools()

	p := &Probe{pidProcMap: make(map[int]*procInternal)}
	parent := &procInternal{pid: os.Getppid(), ppid: 1, ruid: -1, name: "sh"}
	proc := &procInternal{pid: os.Getpid(), ppid: parent.pid, ruid: -2}
	p.pidProcMap[parent.pid] = parent
	p.pidProcMap[proc.pid] = proc
	// A very large uidMin stops the check after the first updateProcess.
	c := &procContainer{userns: &userNs{uidMin: math.MaxInt32}}

	done := make(chan struct{})
	go func() {
		defer close(done)
		p.rootEscalationCheck_uidChange(proc, c)
	}()

	// Read the record after the check wrote it.
	// Do not wait on done first: it would order the accesses.
	time.Sleep(300 * time.Millisecond)
	p.lockProcMux()
	p.isSuspiciousProcess(proc, "test")
	p.unlockProcMux()
	<-done
}

func TestRedactedCmds(t *testing.T) {
	tests := []struct {
		cmds             []string
		want             bool
		byCommonPatterns bool
	}{
		{
			cmds:             []string{"set", "PASSWORD=", "abcdefghijklmnop", "more commands"},
			want:             true,
			byCommonPatterns: true,
		},
		{
			cmds:             []string{"set", "DBMPassWORD:abcdefghijklmnop", "more commands"},
			want:             true,
			byCommonPatterns: true,
		},
		{
			cmds:             []string{"set", "DBM", "mysecretdb", "more commands"},
			want:             false,
			byCommonPatterns: false,
		},
		{
			cmds:             []string{"api_token:12345abcdefghijklmnop", "set", "apiToken"},
			want:             true,
			byCommonPatterns: true,
		},
		{
			cmds:             []string{"-key=", "AIDA11ABLZS4A3QDU576", "set", "AWSapi"},
			want:             true,
			byCommonPatterns: true,
		},
		{
			cmds:             []string{"-key=", "AIDA1111222233334444", "set", "AWSapi", "Entropy too low"},
			want:             true,
			byCommonPatterns: true,
		},
		{
			cmds:             []string{"-pass=", "AIDA1111222233334444", "set", "AWSapi", "Entropy too low"},
			want:             false,
			byCommonPatterns: false,
		},
	}

	for i, tt := range tests {
		res, byCommonPatterns := redactedSensitiveString(tt.cmds)
		if tt.want {
			if res[0] != share.MaskSensitiveData {
				t.Errorf("[%d] Error: should detect: %v\n", i, tt.cmds)
			} else if tt.byCommonPatterns != byCommonPatterns {
				t.Errorf("[%d] Error: should detect byCommonPatterns: %v\n", i, byCommonPatterns)
			}
		} else {
			if res[0] == share.MaskSensitiveData {
				t.Errorf("[%d] Error: should not detect: %v\n", i, tt.cmds)
			}
		}
	}
}

func setAndCompareCustomSecretPatterns(t *testing.T, idx int, config secrets.SecretPatternConfig) {
	data, err := json.Marshal(&config)
	if err != nil {
		t.Errorf("[%d] Error: json.Marshal: %v\n", idx, err)
	}
	SetCustomSecretPatterns(data)

	expectedRegexpsLen := utils.NewSetFromStringSlice(config.PatternList).Cardinality()
	if len(customSecretRegexps) != expectedRegexpsLen {
		t.Errorf("[%d] Error: Expect len=%d but get %d\n", idx, expectedRegexpsLen, len(customSecretRegexps))
	}
	for _, p := range config.PatternList {
		found := false
		for _, regexp := range customSecretRegexps {
			if regexp.String() == p {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("[%d] Error: regexp for expr %s not found\n", idx, p)
		}
	}
}

func TestSetCustomSecretPatterns(t *testing.T) {
	config := secrets.SecretPatternConfig{
		PatternList: []string{"abc", "def"},
	}

	setAndCompareCustomSecretPatterns(t, 1, config)

	config2 := secrets.SecretPatternConfig{
		PatternList: []string{"123", "abc", "xyz"},
	}
	setAndCompareCustomSecretPatterns(t, 2, config2)

	config3 := secrets.SecretPatternConfig{
		PatternList: []string{"123", "abc", "xyz", "456", "456", "456", "456", "a-123", "123"},
	}
	setAndCompareCustomSecretPatterns(t, 3, config3)
}
