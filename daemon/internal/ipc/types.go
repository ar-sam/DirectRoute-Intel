package ipc

import (
	"co.directroute/daemon/internal/logbuf"
	"co.directroute/daemon/internal/policy"
)

const (
	DefaultSocketPath = "/var/run/co.directroute/control.sock"
	MaxFrameBytes     = 1 << 20 // 1 MiB
)

type ActiveVPNKind string

const (
	VPNKindHappTun   ActiveVPNKind = "happ_tun"
	VPNKindHappProxy ActiveVPNKind = "happ_proxy"
	VPNKindOpenVPN   ActiveVPNKind = "openvpn"
	VPNKindAmnezia   ActiveVPNKind = "amnezia"
	VPNKindWireGuard ActiveVPNKind = "wireguard"
	VPNKindIKEv2     ActiveVPNKind = "ikev2"
	VPNKindOther     ActiveVPNKind = "other"
	VPNKindNone      ActiveVPNKind = "none"
)

type DaemonState string

const (
	StateStandby     DaemonState = "standby"
	StateArmed       DaemonState = "armed"
	StateReconciling DaemonState = "reconciling"
	StateQuiesced    DaemonState = "quiesced"
	StateError       DaemonState = "error"
)

type ActiveVPNInfo struct {
	Kind             ActiveVPNKind `json:"kind"`
	Name             string        `json:"name"`
	Interface        *string       `json:"interface,omitempty"`
	ProxyPort        *int          `json:"proxyPort,omitempty"`
	KillSwitchActive bool          `json:"killSwitchActive"`
	HasIPv6          bool          `json:"hasIPv6"`
}

type DaemonStatus struct {
	State                DaemonState   `json:"state"`
	Enabled              bool          `json:"enabled"`
	ActiveVPN            ActiveVPNInfo `json:"activeVPN"`
	PhysicalInterface    *string       `json:"physicalInterface,omitempty"`
	PhysicalGateway      *string       `json:"physicalGateway,omitempty"`
	UtunName             *string       `json:"utunName,omitempty"`
	FakeIPRange          *string       `json:"fakeIPRange,omitempty"`
	RuleCount            int           `json:"ruleCount"`
	BlockDoH             bool          `json:"blockDoH"`
	StrictUnlisted       bool          `json:"strictUnlisted"`
	PFActive             bool          `json:"pfActive"`
	PFAnchorInstalled    bool          `json:"pfAnchorInstalled"`
	LittleSnitchDetected bool          `json:"littleSnitchDetected"`
	LastError            *string       `json:"lastError,omitempty"`
	DNSPoisonNotice      *string       `json:"dnsPoisonNotice,omitempty"`
	PoisonedDomains      []string      `json:"poisonedDomains,omitempty"`
	DaemonVersion        *string       `json:"daemonVersion,omitempty"`
	UptimeSeconds        *int          `json:"uptimeSeconds,omitempty"`
}

type DaemonLogsResult struct {
	Entries []logbuf.Entry `json:"entries"`
}

type DaemonUninstallResult struct {
	Uninstalled bool    `json:"uninstalled"`
	Message     *string `json:"message,omitempty"`
}

type EnableParams struct {
	Rules          []policy.Rule `json:"rules"`
	BlockDoH       bool          `json:"blockDoH"`
	StrictUnlisted bool          `json:"strictUnlisted"`
}

type ApplyRulesParams struct {
	Rules    []policy.Rule `json:"rules"`
	BlockDoH bool          `json:"blockDoH"`
}

type GetLogsParams struct {
	Limit int `json:"limit"`
}

type SelfUninstallParams struct {
	RemoveUserData bool `json:"removeUserData"`
}

type SetUIActiveParams struct {
	Active bool `json:"active"`
}

type Event struct {
	Event  string        `json:"event"`
	Status *DaemonStatus `json:"status,omitempty"`
}

type ErrorPayload struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type Response struct {
	ID     string        `json:"id"`
	OK     bool          `json:"ok"`
	Result any           `json:"result"`
	Error  *ErrorPayload `json:"error"`
}
