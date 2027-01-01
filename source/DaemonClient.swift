import Darwin
import Foundation

// MARK: - Daemon IPC Data Contracts

enum ActiveVPNKind: String, Codable, Sendable {
  case happTun = "happ_tun"
  case happProxy = "happ_proxy"
  case openvpn = "openvpn"
  case amnezia = "amnezia"
  case wireguard = "wireguard"
  case ikev2 = "ikev2"
  case other = "other"
  case none = "none"

  init(from decoder: Decoder) throws {
    let raw = try decoder.singleValueContainer().decode(String.self).lowercased()
    switch raw {
    case "happ_tun", "happ tun": self = .happTun
    case "happ_proxy", "happ proxy": self = .happProxy
    case "openvpn", "openvpn connect": self = .openvpn
    case "amnezia", "amneziavpn": self = .amnezia
    case "wireguard": self = .wireguard
    case "ikev2": self = .ikev2
    case "none", "": self = .none
    default: self = .other
    }
  }
}

struct ActiveVPNInfo: Codable, Equatable, Sendable {
  var kind: ActiveVPNKind = .none
  var name: String = ""
  var interfaceName: String?
  var proxyPort: Int?
  var killSwitchActive: Bool = false
  var hasIPv6: Bool = false

  private enum CodingKeys: String, CodingKey {
    case kind, name, proxyPort, killSwitchActive, hasIPv6
    case interfaceName = "interface"
  }

  init(
    kind: ActiveVPNKind = .none,
    name: String = "",
    interfaceName: String? = nil,
    proxyPort: Int? = nil,
    killSwitchActive: Bool = false,
    hasIPv6: Bool = false
  ) {
    self.kind = kind
    self.name = name
    self.interfaceName = interfaceName
    self.proxyPort = proxyPort
    self.killSwitchActive = killSwitchActive
    self.hasIPv6 = hasIPv6
  }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    self.kind = (try? c.decode(ActiveVPNKind.self, forKey: .kind)) ?? .none
    self.name = (try? c.decode(String.self, forKey: .name)) ?? ""
    self.interfaceName = try? c.decodeIfPresent(String.self, forKey: .interfaceName)
    self.proxyPort = try? c.decodeIfPresent(Int.self, forKey: .proxyPort)
    self.killSwitchActive = (try? c.decode(Bool.self, forKey: .killSwitchActive)) ?? false
    self.hasIPv6 = (try? c.decode(Bool.self, forKey: .hasIPv6)) ?? false
  }
}

enum DaemonState: String, Codable, Sendable {
  case standby
  case armed
  case reconciling
  case retrying
  case quiesced
  case error

  init(from decoder: Decoder) throws {
    let raw = try decoder.singleValueContainer().decode(String.self).lowercased()
    switch raw {
    case "armed", "active": self = .armed
    case "reconciling": self = .reconciling
    case "retrying": self = .retrying
    case "quiesced": self = .quiesced
    case "error": self = .error
    default: self = .standby
    }
  }
}

struct VPNBlockAlert: Codable, Equatable, Sendable {
  var pid: Int?
  var procPath: String?
  var domain: String?
  var dstIP: String?
  var reason: String?
  var timestamp: String?

  init(
    pid: Int? = nil,
    procPath: String? = nil,
    domain: String? = nil,
    dstIP: String? = nil,
    reason: String? = nil,
    timestamp: String? = nil
  ) {
    self.pid = pid
    self.procPath = procPath
    self.domain = domain
    self.dstIP = dstIP
    self.reason = reason
    self.timestamp = timestamp
  }

  private enum CodingKeys: String, CodingKey {
    case pid, procPath, domain, dstIP, reason, timestamp
  }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    self.pid = try? c.decodeIfPresent(Int.self, forKey: .pid)
    self.procPath = try? c.decodeIfPresent(String.self, forKey: .procPath)
    self.domain = try? c.decodeIfPresent(String.self, forKey: .domain)
    self.dstIP = try? c.decodeIfPresent(String.self, forKey: .dstIP)
    self.reason = try? c.decodeIfPresent(String.self, forKey: .reason)
    self.timestamp = try? c.decodeIfPresent(String.self, forKey: .timestamp)
  }
}

enum ExcludedAppState: String, Codable, Sendable {
  case running
  case stopped
  case missing
  case rejected

  init(from decoder: Decoder) throws {
    let raw = try decoder.singleValueContainer().decode(String.self).lowercased()
    switch raw {
    case "running": self = .running
    case "missing": self = .missing
    case "rejected": self = .rejected
    default: self = .stopped
    }
  }
}

struct ExcludedAppRuntimeStatus: Codable, Equatable, Sendable {
  var appID: String
  var state: ExcludedAppState = .stopped
  var activePIDs: [Int] = []
  var directFlows: Int = 0
  var mruHits: UInt64 = 0
  var mruMisses: UInt64 = 0
  var lastError: String?

  private enum CodingKeys: String, CodingKey {
    case appID, state, activePIDs, directFlows, mruHits, mruMisses, lastError
  }

  init(
    appID: String,
    state: ExcludedAppState = .stopped,
    activePIDs: [Int] = [],
    directFlows: Int = 0,
    mruHits: UInt64 = 0,
    mruMisses: UInt64 = 0,
    lastError: String? = nil
  ) {
    self.appID = appID
    self.state = state
    self.activePIDs = activePIDs
    self.directFlows = directFlows
    self.mruHits = mruHits
    self.mruMisses = mruMisses
    self.lastError = lastError
  }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    self.appID = (try? c.decode(String.self, forKey: .appID)) ?? ""
    self.state = (try? c.decodeIfPresent(ExcludedAppState.self, forKey: .state)) ?? .stopped
    self.activePIDs = (try? c.decodeIfPresent([Int].self, forKey: .activePIDs)) ?? []
    self.directFlows = (try? c.decodeIfPresent(Int.self, forKey: .directFlows)) ?? 0
    self.mruHits = (try? c.decodeIfPresent(UInt64.self, forKey: .mruHits)) ?? 0
    self.mruMisses = (try? c.decodeIfPresent(UInt64.self, forKey: .mruMisses)) ?? 0
    let err = try? c.decodeIfPresent(String.self, forKey: .lastError)
    self.lastError = (err?.isEmpty == true) ? nil : err
  }
}

struct DaemonStatus: Codable, Equatable, Sendable {
  var state: DaemonState = .standby
  var enabled: Bool = false
  var activeVPN: ActiveVPNInfo = ActiveVPNInfo()
  var physicalInterface: String?
  var physicalGateway: String?
  var utunName: String?
  var fakeIPRange: String?
  var ruleCount: Int = 0
  var blockDoH: Bool = true
  var strictUnlisted: Bool = false
  var pfActive: Bool = false
  var pfAnchorInstalled: Bool = false
  var littleSnitchDetected: Bool = false
  var lastError: String?
  var dnsPoisonNotice: String?
  var poisonedDomains: [String]?
  var daemonVersion: String?
  var uptimeSeconds: Int?
  var encryptedDNSDegraded: Bool = false
  var strictKillSwitch: Bool = false
  var transitionGraceActive: Bool = false
  var vpnDegraded: Bool = false
  var dnsWarning: String?
  var vpnBlockAlert: VPNBlockAlert?
  var excludedAppStatuses: [ExcludedAppRuntimeStatus]?
  var vpnStalled: Bool = false
  var reconnectPauseActive: Bool = false
  var reconnectPauseRemainingSec: Int? = nil

  private enum CodingKeys: String, CodingKey {
    case state, enabled, activeVPN, physicalInterface, physicalGateway
    case utunName, fakeIPRange, ruleCount, blockDoH, strictUnlisted
    case pfActive, pfAnchorInstalled, littleSnitchDetected, lastError
    case dnsPoisonNotice, poisonedDomains
    case daemonVersion, uptimeSeconds
    case encryptedDNSDegraded, strictKillSwitch, transitionGraceActive, vpnDegraded, dnsWarning
    case vpnBlockAlert, excludedAppStatuses
    case vpnStalled, reconnectPauseActive, reconnectPauseRemainingSec
  }

  init() {}

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    self.state = (try? c.decode(DaemonState.self, forKey: .state)) ?? .standby
    self.enabled = (try? c.decode(Bool.self, forKey: .enabled)) ?? false
    self.activeVPN = (try? c.decode(ActiveVPNInfo.self, forKey: .activeVPN)) ?? ActiveVPNInfo()
    self.physicalInterface = try? c.decodeIfPresent(String.self, forKey: .physicalInterface)
    self.physicalGateway = try? c.decodeIfPresent(String.self, forKey: .physicalGateway)
    self.utunName = try? c.decodeIfPresent(String.self, forKey: .utunName)
    self.fakeIPRange = try? c.decodeIfPresent(String.self, forKey: .fakeIPRange)
    self.ruleCount = (try? c.decode(Int.self, forKey: .ruleCount)) ?? 0
    self.blockDoH = (try? c.decode(Bool.self, forKey: .blockDoH)) ?? true
    self.strictUnlisted = (try? c.decode(Bool.self, forKey: .strictUnlisted)) ?? false
    self.pfActive = (try? c.decode(Bool.self, forKey: .pfActive)) ?? false
    self.pfAnchorInstalled = (try? c.decode(Bool.self, forKey: .pfAnchorInstalled)) ?? false
    self.littleSnitchDetected = (try? c.decode(Bool.self, forKey: .littleSnitchDetected)) ?? false
    self.lastError = try? c.decodeIfPresent(String.self, forKey: .lastError)
    self.dnsPoisonNotice = try? c.decodeIfPresent(String.self, forKey: .dnsPoisonNotice)
    self.poisonedDomains = try? c.decodeIfPresent([String].self, forKey: .poisonedDomains)
    self.daemonVersion = try? c.decodeIfPresent(String.self, forKey: .daemonVersion)
    self.uptimeSeconds = try? c.decodeIfPresent(Int.self, forKey: .uptimeSeconds)
    self.encryptedDNSDegraded =
      (try? c.decodeIfPresent(Bool.self, forKey: .encryptedDNSDegraded)) ?? false
    self.strictKillSwitch =
      (try? c.decodeIfPresent(Bool.self, forKey: .strictKillSwitch)) ?? false
    self.transitionGraceActive =
      (try? c.decodeIfPresent(Bool.self, forKey: .transitionGraceActive)) ?? false
    self.vpnDegraded =
      (try? c.decodeIfPresent(Bool.self, forKey: .vpnDegraded)) ?? false
    self.dnsWarning = try? c.decodeIfPresent(String.self, forKey: .dnsWarning)
    self.vpnBlockAlert = try? c.decodeIfPresent(VPNBlockAlert.self, forKey: .vpnBlockAlert)
    self.excludedAppStatuses =
      try? c.decodeIfPresent([ExcludedAppRuntimeStatus].self, forKey: .excludedAppStatuses)
    self.vpnStalled =
      (try? c.decodeIfPresent(Bool.self, forKey: .vpnStalled)) ?? false
    self.reconnectPauseActive =
      (try? c.decodeIfPresent(Bool.self, forKey: .reconnectPauseActive)) ?? false
    self.reconnectPauseRemainingSec =
      try? c.decodeIfPresent(Int.self, forKey: .reconnectPauseRemainingSec)
  }
}

struct DaemonLogEntry: Codable, Identifiable, Equatable, Sendable {
  var id: String
  var timestamp: String
  var level: String
  var component: String
  var message: String

  private enum CodingKeys: String, CodingKey {
    case id, timestamp, level, component, message
  }

  init(
    id: String = UUID().uuidString,
    timestamp: String,
    level: String,
    component: String,
    message: String
  ) {
    self.id = id
    self.timestamp = timestamp
    self.level = level
    self.component = component
    self.message = message
  }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    self.timestamp = (try? c.decode(String.self, forKey: .timestamp)) ?? ""
    self.level = (try? c.decode(String.self, forKey: .level)) ?? "INFO"
    self.component = (try? c.decode(String.self, forKey: .component)) ?? "daemon"
    self.message = (try? c.decode(String.self, forKey: .message)) ?? ""
    self.id =
      (try? c.decode(String.self, forKey: .id))
      ?? "\(timestamp)-\(level)-\(component)-\(message.hashValue)"
  }
}

struct DaemonLogsResult: Codable, Sendable {
  var entries: [DaemonLogEntry]

  init(entries: [DaemonLogEntry] = []) {
    self.entries = entries
  }

  private enum CodingKeys: String, CodingKey { case entries }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    self.entries = (try? c.decode([DaemonLogEntry].self, forKey: .entries)) ?? []
  }
}

struct DaemonUninstallResult: Codable, Sendable {
  var uninstalled: Bool
  var message: String?

  private enum CodingKeys: String, CodingKey { case uninstalled, message }

  init(uninstalled: Bool = true, message: String? = nil) {
    self.uninstalled = uninstalled
    self.message = message
  }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    self.uninstalled = (try? c.decode(Bool.self, forKey: .uninstalled)) ?? true
    self.message = try? c.decodeIfPresent(String.self, forKey: .message)
  }
}

// MARK: - Stage 1 Direct Probe & Stage 2 Live Capture Contracts

struct DirectProbeResult: Codable, Equatable, Sendable {
  let finalURL: String
  let resolvedIP: String
  let statusCode: Int
  let contentType: String
  let wafSuspected: Bool
  let html: String
  let htmlTruncated: Bool

  private enum CodingKeys: String, CodingKey {
    case finalURL = "final_url"
    case resolvedIP = "resolved_ip"
    case statusCode = "status_code"
    case contentType = "content_type"
    case wafSuspected = "waf_suspected"
    case html
    case htmlTruncated = "html_truncated"
  }

  init(
    finalURL: String,
    resolvedIP: String,
    statusCode: Int,
    contentType: String,
    wafSuspected: Bool,
    html: String,
    htmlTruncated: Bool
  ) {
    self.finalURL = finalURL
    self.resolvedIP = resolvedIP
    self.statusCode = statusCode
    self.contentType = contentType
    self.wafSuspected = wafSuspected
    self.html = html
    self.htmlTruncated = htmlTruncated
  }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    self.finalURL = (try? c.decode(String.self, forKey: .finalURL)) ?? ""
    self.resolvedIP = (try? c.decode(String.self, forKey: .resolvedIP)) ?? ""
    self.statusCode = (try? c.decode(Int.self, forKey: .statusCode)) ?? 0
    self.contentType = (try? c.decode(String.self, forKey: .contentType)) ?? ""
    self.wafSuspected = (try? c.decode(Bool.self, forKey: .wafSuspected)) ?? false
    self.html = (try? c.decode(String.self, forKey: .html)) ?? ""
    self.htmlTruncated = (try? c.decode(Bool.self, forKey: .htmlTruncated)) ?? false
  }
}

struct DirectCSSStylesheet: Codable, Equatable, Sendable {
  let url: String
  let content: String
  let truncated: Bool

  init(url: String, content: String, truncated: Bool) {
    self.url = url
    self.content = content
    self.truncated = truncated
  }
}

struct DirectCSSProbeResult: Codable, Equatable, Sendable {
  let stylesheets: [DirectCSSStylesheet]

  init(stylesheets: [DirectCSSStylesheet] = []) {
    self.stylesheets = stylesheets
  }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    self.stylesheets = (try? c.decode([DirectCSSStylesheet].self, forKey: .stylesheets)) ?? []
  }

  private enum CodingKeys: String, CodingKey {
    case stylesheets
  }
}

struct CaptureObservation: Codable, Equatable, Sendable {
  let domain: String
  let count: Int
  let sources: [String]
  let lastAction: String?
  let failureCount: Int
  let lastFailureKind: String?
  let hasECH: Bool
  let dohSuspected: Bool

  private enum CodingKeys: String, CodingKey {
    case domain, count, sources
    case lastAction = "last_action"
    case failureCount = "failure_count"
    case lastFailureKind = "last_failure_kind"
    case hasECH = "has_ech"
    case dohSuspected = "doh_suspected"
  }

  init(
    domain: String,
    count: Int = 1,
    sources: [String] = [],
    lastAction: String? = nil,
    failureCount: Int = 0,
    lastFailureKind: String? = nil,
    hasECH: Bool = false,
    dohSuspected: Bool = false
  ) {
    self.domain = domain
    self.count = count
    self.sources = sources
    self.lastAction = lastAction
    self.failureCount = failureCount
    self.lastFailureKind = lastFailureKind
    self.hasECH = hasECH
    self.dohSuspected = dohSuspected
  }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    self.domain = (try? c.decode(String.self, forKey: .domain)) ?? ""
    self.count = (try? c.decodeIfPresent(Int.self, forKey: .count)) ?? 0
    self.sources = (try? c.decodeIfPresent([String].self, forKey: .sources)) ?? []
    self.lastAction = try? c.decodeIfPresent(String.self, forKey: .lastAction)
    self.failureCount = (try? c.decodeIfPresent(Int.self, forKey: .failureCount)) ?? 0
    self.lastFailureKind = try? c.decodeIfPresent(String.self, forKey: .lastFailureKind)
    self.hasECH = (try? c.decodeIfPresent(Bool.self, forKey: .hasECH)) ?? false
    self.dohSuspected = (try? c.decodeIfPresent(Bool.self, forKey: .dohSuspected)) ?? false
  }
}

struct StartCaptureResult: Codable, Equatable, Sendable {
  let sessionID: String
  let phase: String
  let expiresAtUnix: Int64
  let tempApexActive: Bool
  let tempApexDomain: String?

  private enum CodingKeys: String, CodingKey {
    case sessionID = "session_id"
    case phase
    case expiresAtUnix = "expires_at_unix"
    case tempApexActive = "temp_apex_active"
    case tempApexDomain = "temp_apex_domain"
  }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    self.sessionID = (try? c.decode(String.self, forKey: .sessionID)) ?? ""
    self.phase = (try? c.decode(String.self, forKey: .phase)) ?? "baseline"
    self.expiresAtUnix = (try? c.decode(Int64.self, forKey: .expiresAtUnix)) ?? 0
    self.tempApexActive = (try? c.decodeIfPresent(Bool.self, forKey: .tempApexActive)) ?? false
    self.tempApexDomain = try? c.decodeIfPresent(String.self, forKey: .tempApexDomain)
  }
}

struct PollCaptureResult: Codable, Equatable, Sendable {
  let sessionID: String
  let phase: String
  let baselineRemainingSec: Int
  let captureRemainingSec: Int
  let tempApexActive: Bool
  let tempApexRevertReason: String?
  let echWarning: Bool
  let dohWarning: Bool
  let droppedOverflowCount: Int
  let observations: [CaptureObservation]

  private enum CodingKeys: String, CodingKey {
    case sessionID = "session_id"
    case phase
    case baselineRemainingSec = "baseline_remaining_sec"
    case captureRemainingSec = "capture_remaining_sec"
    case tempApexActive = "temp_apex_active"
    case tempApexRevertReason = "temp_apex_revert_reason"
    case echWarning = "ech_warning"
    case dohWarning = "doh_warning"
    case droppedOverflowCount = "dropped_overflow_count"
    case observations
  }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    self.sessionID = (try? c.decode(String.self, forKey: .sessionID)) ?? ""
    self.phase = (try? c.decode(String.self, forKey: .phase)) ?? "idle"
    self.baselineRemainingSec = (try? c.decodeIfPresent(Int.self, forKey: .baselineRemainingSec)) ?? 0
    self.captureRemainingSec = (try? c.decodeIfPresent(Int.self, forKey: .captureRemainingSec)) ?? 0
    self.tempApexActive = (try? c.decodeIfPresent(Bool.self, forKey: .tempApexActive)) ?? false
    self.tempApexRevertReason = try? c.decodeIfPresent(String.self, forKey: .tempApexRevertReason)
    self.echWarning = (try? c.decodeIfPresent(Bool.self, forKey: .echWarning)) ?? false
    self.dohWarning = (try? c.decodeIfPresent(Bool.self, forKey: .dohWarning)) ?? false
    self.droppedOverflowCount = (try? c.decodeIfPresent(Int.self, forKey: .droppedOverflowCount)) ?? 0
    self.observations = (try? c.decodeIfPresent([CaptureObservation].self, forKey: .observations)) ?? []
  }
}

typealias StopCaptureResult = PollCaptureResult

// MARK: - RPC Wire Envelopes

private struct EmptyParams: Encodable, Sendable {}

private struct EnableParams: Encodable, Sendable {
  let rules: [WireRule]
  let blockDoH: Bool
  let strictUnlisted: Bool
  let strictKillSwitch: Bool?
  let customProxyPort: Int?
  let customDoHURL: String?
  let customDoTHost: String?
  let customDoHBootstrapIP: String?
  let vpnBypassDomains: [String]?
  let vpnBypassScanOK: Bool?
  let discoveredVPNBypassDomains: [String]?
  let excludedApps: [ExcludedAppDTO]?
}

private struct ApplyRulesParams: Encodable, Sendable {
  let rules: [WireRule]
  let blockDoH: Bool
  let strictKillSwitch: Bool?
  let customProxyPort: Int?
  let customDoHURL: String?
  let customDoTHost: String?
  let customDoHBootstrapIP: String?
  let vpnBypassDomains: [String]?
  let vpnBypassScanOK: Bool?
  let discoveredVPNBypassDomains: [String]?
  let excludedApps: [ExcludedAppDTO]?
}

private struct ProbeDirectURLParams: Encodable, Sendable {
  let url: String
}

private struct ProbeDirectSameHostCSSParams: Encodable, Sendable {
  let host: String
  let urls: [String]
}

private struct StartCaptureParams: Encodable, Sendable {
  let targetHost: String
  let durationSec: Int
  let baselineSec: Int
  let tempApexDirect: Bool

  private enum CodingKeys: String, CodingKey {
    case targetHost = "target_host"
    case durationSec = "duration_sec"
    case baselineSec = "baseline_sec"
    case tempApexDirect = "temp_apex_direct"
  }
}

private struct CaptureSessionParams: Encodable, Sendable {
  let sessionID: String

  private enum CodingKeys: String, CodingKey {
    case sessionID = "session_id"
  }
}

private struct AppLifecycleHintParams: Encodable, Sendable {
  let pid: Int
  let bundlePath: String
  let launched: Bool
}

private struct PauseKillSwitchParams: Encodable, Sendable {
  let durationSeconds: Int
}

private struct GetLogsParams: Encodable, Sendable {
  let limit: Int
}

private struct SelfUninstallParams: Encodable, Sendable {
  let removeUserData: Bool
}

private struct SetUIActiveParams: Encodable, Sendable {
  let active: Bool
}

private struct RPCEvent: Decodable {
  let event: String
  let status: DaemonStatus?
}

private struct RPCRequest<P: Encodable>: Encodable {
  let id: String
  let method: String
  let params: P
}

private struct RPCErrorPayload: Decodable {
  let code: String?
  let message: String?
}

private struct RPCResponse<R: Decodable>: Decodable {
  let id: String?
  let ok: Bool
  let result: R?
  let error: RPCErrorPayload?
}

enum DaemonError: Error, Equatable, Sendable {
  case socketMissing
  case connectionRefused(Int32)
  case timeout
  case frameTooLarge
  case invalidResponse(String)
  case remoteError(code: String, message: String)

  var isOffline: Bool {
    switch self {
    case .socketMissing, .connectionRefused:
      return true
    default:
      return false
    }
  }

  func localizedMessage(fa: Bool) -> String {
    switch self {
    case .socketMissing:
      return L10n.t(
        fa,
        "سرویس پس‌زمینه DirectRoute هنوز نصب یا راه‌اندازی نشده است.",
        "The DirectRoute background service is not installed or running yet.")
    case .connectionRefused:
      return L10n.t(
        fa,
        "اتصال به سرویس پس‌زمینه برقرار نشد. سرویس در حال راه‌اندازی مجدد است.",
        "Could not connect to the background service. It may be restarting.")
    case .timeout:
      return L10n.t(
        fa,
        "پاسخ سرویس پس‌زمینه طول کشید. دوباره امتحان کنید.",
        "The background service took too long to respond. Please try again.")
    case .frameTooLarge:
      return L10n.t(
        fa,
        "اندازه پیام از سقف مجاز ۱ مگابایت بیشتر شد.",
        "IPC message exceeded the 1 MiB limit.")
    case .invalidResponse(let detail):
      return L10n.t(
        fa,
        "پاسخ نامعتبر از سرویس پس‌زمینه: \(detail)",
        "Invalid response from background service: \(detail)")
    case .remoteError(_, let msg):
      return msg
    }
  }
}

// MARK: - Persistent Push Event Stream Handle

final class EventStreamHandle: @unchecked Sendable {
  private let lock = NSLock()
  private var cancelled = false
  private var fd: Int32 = -1

  func setFD(_ newFD: Int32) -> Bool {
    lock.lock()
    defer { lock.unlock() }
    if cancelled {
      return false
    }
    self.fd = newFD
    return true
  }

  func clearFD() {
    lock.lock()
    self.fd = -1
    lock.unlock()
  }

  var isCancelled: Bool {
    lock.lock()
    defer { lock.unlock() }
    return cancelled
  }

  func cancel() {
    lock.lock()
    cancelled = true
    let activeFD = fd
    lock.unlock()
    if activeFD >= 0 {
      _ = Darwin.shutdown(activeFD, SHUT_RDWR)
    }
  }
}

// MARK: - Unix Socket IPC Client

final class DaemonClient: Sendable {
  static let defaultSocketPath = "/var/run/co.directroute/control.sock"
  static let maxFrameBytes = 1_048_576  // 1 MiB

  let socketPath: String
  private let ioQueue = DispatchQueue(label: "co.directroute.ipc", qos: .userInitiated)
  private let controlQueue = DispatchQueue(label: "co.directroute.ipc.control", qos: .userInteractive)
  private let eventQueue = DispatchQueue(label: "co.directroute.ipc.events", qos: .utility)

  init(socketPath: String = DaemonClient.defaultSocketPath) {
    self.socketPath = socketPath
  }

  func getStatus() async throws -> DaemonStatus {
    try await call(method: "get_status", params: EmptyParams(), timeoutSeconds: 4)
  }

  func setUIActive(_ active: Bool) async throws -> DaemonStatus {
    try await call(method: "set_ui_active", params: SetUIActiveParams(active: active), timeoutSeconds: 4)
  }

  /// Opens a persistent AF_UNIX push stream via `subscribe_events`.
  /// Calls `onStatus` with the initial snapshot and every subsequent pushed delta.
  /// Detects daemon crashes/EOF immediately (<10ms) and invokes `onDisconnect`.
  func subscribeEvents(
    onStatus: @escaping @Sendable (DaemonStatus) -> Void,
    onDisconnect: @escaping @Sendable (DaemonError?) -> Void
  ) -> EventStreamHandle {
    let handle = EventStreamHandle()
    let path = self.socketPath

    eventQueue.async {
      guard !handle.isCancelled else { return }

      let payload: Data
      do {
        let req = RPCRequest(id: UUID().uuidString, method: "subscribe_events", params: EmptyParams())
        var encoded = try JSONEncoder().encode(req)
        encoded.append(0x0A)
        payload = encoded
      } catch {
        if !handle.isCancelled {
          onDisconnect(.invalidResponse(error.localizedDescription))
        }
        return
      }

      var disconnectErr: DaemonError?
      do {
        let fd = try Self.openConnectedSocket(socketPath: path, timeoutSeconds: 0)
        guard handle.setFD(fd) else {
          Darwin.close(fd)
          return
        }
        defer {
          handle.clearFD()
          Darwin.close(fd)
        }

        try Self.writeAll(fd: fd, payload: payload)

        let decoder = JSONDecoder()
        var pending = Data()
        pending.reserveCapacity(4096)
        var chunk = [UInt8](repeating: 0, count: 4096)
        var gotInitial = false

        outer: while !handle.isCancelled {
          let n = Darwin.read(fd, &chunk, chunk.count)
          if n > 0 {
            if pending.count + n > Self.maxFrameBytes * 2 {
              disconnectErr = .frameTooLarge
              break outer
            }
            pending.append(contentsOf: chunk[0..<n])

            while let nl = pending.firstIndex(of: 0x0A) {
              let line = Data(pending[pending.startIndex..<nl])
              pending.removeSubrange(pending.startIndex...nl)
              guard !line.isEmpty else { continue }
              if line.count > Self.maxFrameBytes {
                disconnectErr = .frameTooLarge
                break outer
              }

              if !gotInitial {
                let initResp = try decoder.decode(RPCResponse<DaemonStatus>.self, from: line)
                if initResp.ok, let st = initResp.result {
                  gotInitial = true
                  onStatus(st)
                } else {
                  let code = initResp.error?.code ?? "unknown"
                  let msg = initResp.error?.message ?? "Subscription rejected"
                  disconnectErr = .remoteError(code: code, message: msg)
                  break outer
                }
              } else {
                if let ev = try? decoder.decode(RPCEvent.self, from: line),
                  ev.event == "status",
                  let st = ev.status
                {
                  onStatus(st)
                }
              }
            }
          } else if n == 0 {
            // Immediate EOF (daemon exited/crashed/restarted)
            disconnectErr = .connectionRefused(ECONNRESET)
            break outer
          } else if errno == EINTR {
            continue
          } else {
            disconnectErr = .connectionRefused(errno)
            break outer
          }
        }
      } catch let err as DaemonError {
        disconnectErr = err
      } catch {
        disconnectErr = .invalidResponse(error.localizedDescription)
      }

      if !handle.isCancelled {
        onDisconnect(disconnectErr)
      }
    }

    return handle
  }

  func enable(
    rules: [RuleDTO],
    blockDoH: Bool,
    strictUnlisted: Bool,
    strictKillSwitch: Bool? = nil,
    customProxyPort: Int? = nil,
    customDoHURL: String? = nil,
    customDoTHost: String? = nil,
    customDoHBootstrapIP: String? = nil,
    vpnBypassDomains: [String]? = nil,
    vpnBypassScanOK: Bool? = nil,
    discoveredVPNBypassDomains: [String]? = nil,
    excludedApps: [ExcludedAppDTO]? = nil
  ) async throws -> DaemonStatus {
    try await sendEnable(
      rules: rules,
      blockDoH: blockDoH,
      strictUnlisted: strictUnlisted,
      strictKillSwitch: strictKillSwitch,
      customProxyPort: customProxyPort,
      customDoHURL: customDoHURL,
      customDoTHost: customDoTHost,
      customDoHBootstrapIP: customDoHBootstrapIP,
      vpnBypassDomains: vpnBypassDomains,
      vpnBypassScanOK: vpnBypassScanOK,
      discoveredVPNBypassDomains: discoveredVPNBypassDomains,
      excludedApps: excludedApps,
      queue: ioQueue)
  }

  /// Dispatches `enable` on the dedicated high-priority `controlQueue` so recovery
  /// actions (such as turning `strictUnlisted` OFF) never stall behind slow `ioQueue` probes.
  func enableOnControlQueue(
    rules: [RuleDTO],
    blockDoH: Bool,
    strictUnlisted: Bool,
    strictKillSwitch: Bool? = nil,
    customProxyPort: Int? = nil,
    customDoHURL: String? = nil,
    customDoTHost: String? = nil,
    customDoHBootstrapIP: String? = nil,
    vpnBypassDomains: [String]? = nil,
    vpnBypassScanOK: Bool? = nil,
    discoveredVPNBypassDomains: [String]? = nil,
    excludedApps: [ExcludedAppDTO]? = nil
  ) async throws -> DaemonStatus {
    try await sendEnable(
      rules: rules,
      blockDoH: blockDoH,
      strictUnlisted: strictUnlisted,
      strictKillSwitch: strictKillSwitch,
      customProxyPort: customProxyPort,
      customDoHURL: customDoHURL,
      customDoTHost: customDoTHost,
      customDoHBootstrapIP: customDoHBootstrapIP,
      vpnBypassDomains: vpnBypassDomains,
      vpnBypassScanOK: vpnBypassScanOK,
      discoveredVPNBypassDomains: discoveredVPNBypassDomains,
      excludedApps: excludedApps,
      queue: controlQueue)
  }

  private func sendEnable(
    rules: [RuleDTO],
    blockDoH: Bool,
    strictUnlisted: Bool,
    strictKillSwitch: Bool?,
    customProxyPort: Int?,
    customDoHURL: String?,
    customDoTHost: String?,
    customDoHBootstrapIP: String?,
    vpnBypassDomains: [String]?,
    vpnBypassScanOK: Bool?,
    discoveredVPNBypassDomains: [String]?,
    excludedApps: [ExcludedAppDTO]?,
    queue: DispatchQueue
  ) async throws -> DaemonStatus {
    let cleanedBypass = (vpnBypassDomains?.isEmpty == false) ? vpnBypassDomains : nil
    let compiled = RuleCompiler.compile(rules)
    let params = EnableParams(
      rules: compiled.wireRules,
      blockDoH: blockDoH,
      strictUnlisted: strictUnlisted,
      strictKillSwitch: strictKillSwitch,
      customProxyPort: customProxyPort,
      customDoHURL: customDoHURL,
      customDoTHost: customDoTHost,
      customDoHBootstrapIP: customDoHBootstrapIP,
      vpnBypassDomains: cleanedBypass,
      vpnBypassScanOK: vpnBypassScanOK,
      discoveredVPNBypassDomains: discoveredVPNBypassDomains,
      excludedApps: excludedApps
    )
    try preflightFrameSize(params)
    return try await call(
      method: "enable",
      params: params,
      timeoutSeconds: 8,
      queue: queue)
  }

  func pauseKillSwitch(durationSeconds: Int = 60) async throws -> DaemonStatus {
    let clamped = max(10, min(durationSeconds, 600))
    return try await call(
      method: "pause_kill_switch",
      params: PauseKillSwitchParams(durationSeconds: clamped),
      timeoutSeconds: 6,
      queue: controlQueue)
  }

  func disable() async throws -> DaemonStatus {
    try await call(
      method: "disable",
      params: EmptyParams(),
      timeoutSeconds: 6,
      queue: controlQueue)
  }

  /// Lightweight direct IPC disable used on app quit regardless of cached UI armed state.
  /// Runs on dedicated high-priority `controlQueue` so probes never block disarm.
  func disarmForQuit(timeoutSeconds: TimeInterval = 5.0) async {
    let payload: Data
    do {
      let req = RPCRequest(id: UUID().uuidString, method: "disable", params: EmptyParams())
      var encoded = try JSONEncoder().encode(req)
      encoded.append(0x0A)
      payload = encoded
    } catch {
      return
    }
    let path = self.socketPath
    let clamped = max(0.2, min(timeoutSeconds, 8.0))
    await withCheckedContinuation { continuation in
      controlQueue.async {
        _ = try? Self.sendAndReceive(
          socketPath: path, payload: payload, timeoutSeconds: clamped)
        continuation.resume()
      }
    }
  }

  func applyRules(
    rules: [RuleDTO],
    blockDoH: Bool,
    strictKillSwitch: Bool? = nil,
    customProxyPort: Int? = nil,
    customDoHURL: String? = nil,
    customDoTHost: String? = nil,
    customDoHBootstrapIP: String? = nil,
    vpnBypassDomains: [String]? = nil,
    vpnBypassScanOK: Bool? = nil,
    discoveredVPNBypassDomains: [String]? = nil,
    excludedApps: [ExcludedAppDTO]? = nil
  ) async throws -> DaemonStatus {
    let cleanedBypass = (vpnBypassDomains?.isEmpty == false) ? vpnBypassDomains : nil
    let compiled = RuleCompiler.compile(rules)
    let params = ApplyRulesParams(
      rules: compiled.wireRules,
      blockDoH: blockDoH,
      strictKillSwitch: strictKillSwitch,
      customProxyPort: customProxyPort,
      customDoHURL: customDoHURL,
      customDoTHost: customDoTHost,
      customDoHBootstrapIP: customDoHBootstrapIP,
      vpnBypassDomains: cleanedBypass,
      vpnBypassScanOK: vpnBypassScanOK,
      discoveredVPNBypassDomains: discoveredVPNBypassDomains,
      excludedApps: excludedApps
    )
    try preflightFrameSize(params)
    return try await call(
      method: "apply_rules",
      params: params,
      timeoutSeconds: 6)
  }

  func probeDirectURL(url: String) async throws -> DirectProbeResult {
    try await call(
      method: "probe_direct_url",
      params: ProbeDirectURLParams(url: url),
      timeoutSeconds: 15)
  }

  func probeDirectSameHostCSS(host: String, urls: [String]) async throws -> DirectCSSProbeResult {
    try await call(
      method: "probe_direct_same_host_css",
      params: ProbeDirectSameHostCSSParams(host: host, urls: Array(urls.prefix(5))),
      timeoutSeconds: 15)
  }

  func startCapture(
    targetHost: String,
    durationSec: Int = 60,
    baselineSec: Int = 6,
    tempApexDirect: Bool = false
  ) async throws -> StartCaptureResult {
    let clampedDuration = max(15, min(durationSec, 120))
    let clampedBaseline = max(5, min(baselineSec, 8))
    return try await call(
      method: "start_capture",
      params: StartCaptureParams(
        targetHost: targetHost,
        durationSec: clampedDuration,
        baselineSec: clampedBaseline,
        tempApexDirect: tempApexDirect
      ),
      timeoutSeconds: 8)
  }

  func pollCapture(sessionID: String) async throws -> PollCaptureResult {
    try await call(
      method: "poll_capture",
      params: CaptureSessionParams(sessionID: sessionID),
      timeoutSeconds: 5)
  }

  func stopCapture(sessionID: String) async throws -> StopCaptureResult {
    try await call(
      method: "stop_capture",
      params: CaptureSessionParams(sessionID: sessionID),
      timeoutSeconds: 5)
  }

  private func preflightFrameSize<P: Encodable>(_ params: P) throws {
    let req = RPCRequest(id: UUID().uuidString, method: "apply_rules", params: params)
    let encoded = try JSONEncoder().encode(req)
    // Reserve 1 byte for trailing newline delimiter.
    guard encoded.count + 1 <= Self.maxFrameBytes else {
      throw DaemonError.frameTooLarge
    }
  }

  /// Sends a fire-and-forget app launch/terminate hint so the daemon updates PID tracking
  /// immediately without waiting for the delta scan.
  func sendAppLifecycleHint(pid: Int, bundlePath: String, launched: Bool) async {
    let payload: Data
    do {
      let req = RPCRequest(
        id: UUID().uuidString,
        method: "app_lifecycle_hint",
        params: AppLifecycleHintParams(pid: pid, bundlePath: bundlePath, launched: launched)
      )
      var encoded = try JSONEncoder().encode(req)
      encoded.append(0x0A)
      guard encoded.count <= Self.maxFrameBytes else { return }
      payload = encoded
    } catch {
      return
    }
    let path = self.socketPath
    await withCheckedContinuation { continuation in
      ioQueue.async {
        _ = try? Self.sendAndReceive(socketPath: path, payload: payload, timeoutSeconds: 2.0)
        continuation.resume()
      }
    }
  }

  func getLogs(limit: Int = 200) async throws -> DaemonLogsResult {
    try await call(method: "get_logs", params: GetLogsParams(limit: limit), timeoutSeconds: 5)
  }

  func selfUninstall(removeUserData: Bool) async throws -> DaemonUninstallResult {
    try await call(
      method: "self_uninstall",
      params: SelfUninstallParams(removeUserData: removeUserData),
      timeoutSeconds: 15)
  }

  private func call<P: Encodable & Sendable, R: Decodable & Sendable>(
    method: String,
    params: P,
    timeoutSeconds: Int,
    queue: DispatchQueue? = nil
  ) async throws -> R {
    let payload: Data
    do {
      let req = RPCRequest(id: UUID().uuidString, method: method, params: params)
      var encoded = try JSONEncoder().encode(req)
      encoded.append(0x0A)  // '\n'
      guard encoded.count <= Self.maxFrameBytes else {
        throw DaemonError.frameTooLarge
      }
      payload = encoded
    } catch let err as DaemonError {
      throw err
    } catch {
      throw DaemonError.invalidResponse(error.localizedDescription)
    }

    let path = self.socketPath
    let targetQueue = queue ?? self.ioQueue
    return try await withCheckedThrowingContinuation { continuation in
      targetQueue.async {
        do {
          let responseData = try Self.sendAndReceive(
            socketPath: path, payload: payload, timeoutSeconds: TimeInterval(timeoutSeconds))
          let decoded = try JSONDecoder().decode(RPCResponse<R>.self, from: responseData)
          if decoded.ok {
            if let result = decoded.result {
              continuation.resume(returning: result)
            } else {
              throw DaemonError.invalidResponse("Missing result payload")
            }
          } else {
            let code = decoded.error?.code ?? "unknown"
            let msg = decoded.error?.message ?? "Unknown daemon error"
            throw DaemonError.remoteError(code: code, message: msg)
          }
        } catch let err as DaemonError {
          continuation.resume(throwing: err)
        } catch {
          continuation.resume(throwing: DaemonError.invalidResponse(error.localizedDescription))
        }
      }
    }
  }

  private static func openConnectedSocket(socketPath: String, timeoutSeconds: TimeInterval) throws -> Int32 {
    var st = stat()
    guard lstat(socketPath, &st) == 0 else {
      throw DaemonError.socketMissing
    }
    guard (st.st_mode & S_IFMT) == S_IFSOCK else {
      throw DaemonError.socketMissing
    }

    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else {
      throw DaemonError.connectionRefused(errno)
    }

    var noSigPipe: Int32 = 1
    _ = setsockopt(
      fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

    if timeoutSeconds > 0 {
      let sec = Int(timeoutSeconds)
      let usec = Int32((timeoutSeconds - TimeInterval(sec)) * 1_000_000)
      var tv = timeval(tv_sec: sec, tv_usec: usec)
      _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
      _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    }

    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let pathBytes = Array(socketPath.utf8)
    let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
    guard pathBytes.count < maxLen else {
      Darwin.close(fd)
      throw DaemonError.invalidResponse("Socket path too long")
    }
    withUnsafeMutableBytes(of: &addr.sun_path) { rawPtr in
      rawPtr.initializeMemory(as: UInt8.self, repeating: 0)
      for (i, b) in pathBytes.enumerated() {
        rawPtr[i] = b
      }
    }
    let addrLen = socklen_t(
      MemoryLayout.offset(of: \sockaddr_un.sun_path)! + pathBytes.count + 1)

    let connRes = withUnsafePointer(to: &addr) { ptr -> Int32 in
      ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
        Darwin.connect(fd, sa, addrLen)
      }
    }
    if connRes != 0 {
      let err = errno
      Darwin.close(fd)
      if err == ENOENT {
        throw DaemonError.socketMissing
      } else if err == ETIMEDOUT {
        throw DaemonError.timeout
      }
      throw DaemonError.connectionRefused(err)
    }
    return fd
  }

  private static func writeAll(fd: Int32, payload: Data) throws {
    try payload.withUnsafeBytes { rawBuffer in
      guard let base = rawBuffer.baseAddress else { return }
      var sent = 0
      while sent < payload.count {
        let n = Darwin.write(fd, base.advanced(by: sent), payload.count - sent)
        if n > 0 {
          sent += n
        } else if n < 0 && errno == EINTR {
          continue
        } else if errno == EAGAIN || errno == EWOULDBLOCK || errno == ETIMEDOUT {
          throw DaemonError.timeout
        } else {
          throw DaemonError.connectionRefused(errno)
        }
      }
    }
  }

  private static func sendAndReceive(
    socketPath: String,
    payload: Data,
    timeoutSeconds: TimeInterval
  ) throws -> Data {
    let fd = try openConnectedSocket(socketPath: socketPath, timeoutSeconds: timeoutSeconds)
    defer { Darwin.close(fd) }

    try writeAll(fd: fd, payload: payload)

    // Read newline-delimited response (up to 1 MiB)
    var buffer = Data()
    buffer.reserveCapacity(4096)
    var chunk = [UInt8](repeating: 0, count: 4096)

    while true {
      let n = Darwin.read(fd, &chunk, chunk.count)
      if n > 0 {
        if let newlineIdx = chunk[0..<n].firstIndex(of: 0x0A) {
          if buffer.count + newlineIdx > maxFrameBytes {
            throw DaemonError.frameTooLarge
          }
          buffer.append(contentsOf: chunk[0..<newlineIdx])
          break
        } else {
          if buffer.count + n > maxFrameBytes {
            throw DaemonError.frameTooLarge
          }
          buffer.append(contentsOf: chunk[0..<n])
        }
      } else if n == 0 {
        break
      } else if errno == EINTR {
        continue
      } else if errno == EAGAIN || errno == EWOULDBLOCK || errno == ETIMEDOUT {
        throw DaemonError.timeout
      } else {
        throw DaemonError.connectionRefused(errno)
      }
    }

    guard !buffer.isEmpty else {
      throw DaemonError.invalidResponse("Empty response")
    }
    return buffer
  }
}
