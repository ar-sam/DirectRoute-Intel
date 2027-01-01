package ipc

import (
	"co.directroute/daemon/internal/logbuf"
	"co.directroute/daemon/internal/policy"
)

const (
	DefaultSocketPath = "/var/run/co.directroute/control.sock"
	MaxFrameBytes     = 1 << 20 // 1 MiB
	MaxRules          = policy.MaxRules
	MaxTargetBytes    = policy.MaxTargetBytes
)

// WireRule supports both full RuleDTO objects and stripped wire rules
// (target, kind, action, optional dnsMode) for fitting up to 2048 rules under 1 MiB.
// When Enabled is omitted in JSON, it defaults to true so stripped rules are never dropped.
type WireRule struct {
	ID      string        `json:"id,omitempty"`
	Target  string        `json:"target"`
	Action  policy.Action `json:"action"`
	Kind    policy.Kind   `json:"kind"`
	Enabled *bool         `json:"enabled,omitempty"`
	Group   string        `json:"group,omitempty"`
	DNSMode string        `json:"dnsMode,omitempty"`
}

func (w WireRule) ToPolicyRule() policy.Rule {
	enabled := true
	if w.Enabled != nil {
		enabled = *w.Enabled
	}
	return policy.Rule{
		ID:      w.ID,
		Target:  w.Target,
		Action:  w.Action,
		Kind:    w.Kind,
		Enabled: enabled,
		Group:   w.Group,
		DNSMode: w.DNSMode,
	}
}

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
	StateRetrying    DaemonState = "retrying"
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

type VPNBlockAlert struct {
	PID       int    `json:"pid"`
	ProcPath  string `json:"procPath"`
	Domain    string `json:"domain"`
	DstIP     string `json:"dstIP"`
	Reason    string `json:"reason"`
	Timestamp string `json:"timestamp"`
}

type ExcludedAppDTO struct {
	ID                  string `json:"id"`
	Enabled             bool   `json:"enabled"`
	DisplayName         string `json:"displayName"`
	BundleID            string `json:"bundleID"`
	BundlePath          string `json:"bundlePath"`
	MatchScope          string `json:"matchScope"`
	TeamID              string `json:"teamID"`
	DNSMode             string `json:"dnsMode"`
	IncludeSubprocesses bool   `json:"includeSubprocesses"`
}

type ExcludedAppRuntimeStatus struct {
	AppID       string `json:"appID"`
	State       string `json:"state"`
	ActivePIDs  []int  `json:"activePIDs"`
	DirectFlows int    `json:"directFlows"`
	MRUHits     uint64 `json:"mruHits"`
	MRUMisses   uint64 `json:"mruMisses"`
	LastError   string `json:"lastError,omitempty"`
}

type AppLifecycleHintParams struct {
	PID        int    `json:"pid"`
	BundlePath string `json:"bundlePath"`
	Launched   bool   `json:"launched"`
}

type DaemonStatus struct {
	State                 DaemonState                `json:"state"`
	Enabled               bool                       `json:"enabled"`
	ActiveVPN             ActiveVPNInfo              `json:"activeVPN"`
	PhysicalInterface     *string                    `json:"physicalInterface,omitempty"`
	PhysicalGateway       *string                    `json:"physicalGateway,omitempty"`
	UtunName              *string                    `json:"utunName,omitempty"`
	FakeIPRange           *string                    `json:"fakeIPRange,omitempty"`
	RuleCount             int                        `json:"ruleCount"`
	BlockDoH              bool                       `json:"blockDoH"`
	StrictUnlisted        bool                       `json:"strictUnlisted"`
	PFActive              bool                       `json:"pfActive"`
	PFAnchorInstalled     bool                       `json:"pfAnchorInstalled"`
	LittleSnitchDetected  bool                       `json:"littleSnitchDetected"`
	LastError             *string                    `json:"lastError,omitempty"`
	DNSPoisonNotice       *string                    `json:"dnsPoisonNotice,omitempty"`
	PoisonedDomains       []string                   `json:"poisonedDomains,omitempty"`
	DaemonVersion         *string                    `json:"daemonVersion,omitempty"`
	UptimeSeconds         *int                       `json:"uptimeSeconds,omitempty"`
	EncryptedDNSDegraded  bool                       `json:"encryptedDNSDegraded,omitempty"`
	StrictKillSwitch      bool                       `json:"strictKillSwitch,omitempty"`
	TransitionGraceActive bool                       `json:"transitionGraceActive,omitempty"`
	VPNDegraded                bool                       `json:"vpnDegraded,omitempty"`
	VPNStalled                 bool                       `json:"vpnStalled,omitempty"`
	ReconnectPauseActive       bool                       `json:"reconnectPauseActive,omitempty"`
	ReconnectPauseRemainingSec *int                       `json:"reconnectPauseRemainingSec,omitempty"`
	DNSWarning                 *string                    `json:"dnsWarning,omitempty"`
	VPNBlockAlert         *VPNBlockAlert             `json:"vpnBlockAlert,omitempty"`
	ExcludedAppStatuses   []ExcludedAppRuntimeStatus `json:"excludedAppStatuses,omitempty"`
}

type DaemonLogsResult struct {
	Entries []logbuf.Entry `json:"entries"`
}

type DaemonUninstallResult struct {
	Uninstalled bool    `json:"uninstalled"`
	Message     *string `json:"message,omitempty"`
}

type EnableParams struct {
	Rules                []WireRule       `json:"rules"`
	BlockDoH             bool             `json:"blockDoH"`
	StrictUnlisted       bool             `json:"strictUnlisted"`
	StrictKillSwitch     *bool            `json:"strictKillSwitch,omitempty"`
	CustomProxyPort      *int             `json:"customProxyPort,omitempty"`
	CustomDoHURL         *string          `json:"customDoHURL,omitempty"`
	CustomDoTHost        *string          `json:"customDoTHost,omitempty"`
	CustomDoHBootstrapIP *string          `json:"customDoHBootstrapIP,omitempty"`
	VPNBypassDomains           []string         `json:"vpnBypassDomains,omitempty"`
	VPNBypassScanOK            *bool            `json:"vpnBypassScanOK,omitempty"`
	DiscoveredVPNBypassDomains []string         `json:"discoveredVPNBypassDomains,omitempty"`
	ExcludedApps               []ExcludedAppDTO `json:"excludedApps,omitempty"`
	VPNDNSMode                 *string          `json:"vpnDNSMode,omitempty"`
}

type ApplyRulesParams struct {
	Rules                      []WireRule       `json:"rules"`
	BlockDoH                   bool             `json:"blockDoH"`
	StrictKillSwitch           *bool            `json:"strictKillSwitch,omitempty"`
	CustomProxyPort            *int             `json:"customProxyPort,omitempty"`
	CustomDoHURL               *string          `json:"customDoHURL,omitempty"`
	CustomDoTHost              *string          `json:"customDoTHost,omitempty"`
	CustomDoHBootstrapIP       *string          `json:"customDoHBootstrapIP,omitempty"`
	VPNBypassDomains           []string         `json:"vpnBypassDomains,omitempty"`
	VPNBypassScanOK            *bool            `json:"vpnBypassScanOK,omitempty"`
	DiscoveredVPNBypassDomains []string         `json:"discoveredVPNBypassDomains,omitempty"`
	ExcludedApps               []ExcludedAppDTO `json:"excludedApps,omitempty"`
	VPNDNSMode                 *string          `json:"vpnDNSMode,omitempty"`
}

type ProbeDirectURLParams struct {
	URL string `json:"url"`
}

type ProbeDirectSameHostCSSParams struct {
	Host string   `json:"host"`
	URLs []string `json:"urls"`
}

type StartCaptureParams struct {
	TargetHost     string `json:"target_host"`
	DurationSec    int    `json:"duration_sec"`
	BaselineSec    int    `json:"baseline_sec"`
	TempApexDirect bool   `json:"temp_apex_direct"`
}

type CaptureSessionParams struct {
	SessionID string `json:"session_id,omitempty"`
}

type PauseKillSwitchParams struct {
	DurationSeconds int `json:"durationSeconds"`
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
