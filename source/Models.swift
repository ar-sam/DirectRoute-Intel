import Darwin
import Foundation

// MARK: - App Constants

enum AppConstants {
  static let maxRules = 2048
  static let currentSchemaVersion = 6
  static let maxTargetBytes = 253
}

// MARK: - Rule & IPC DTOs

enum RuleOrigin: String, Codable, CaseIterable, Sendable {
  case manual
  case discoveredAuto
  case imported

  init(from decoder: Decoder) throws {
    let raw = try decoder.singleValueContainer().decode(String.self).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    switch raw {
    case "discoveredauto", "discovered_auto", "auto":
      self = .discoveredAuto
    case "imported", "import":
      self = .imported
    default:
      self = .manual
    }
  }
}

struct DependencyMetadata: Codable, Equatable, Sendable {
  var discoveredVia: String?
  var riskTier: String?
  var lastScannedAt: Date?

  init(discoveredVia: String? = nil, riskTier: String? = nil, lastScannedAt: Date? = nil) {
    self.discoveredVia = discoveredVia
    self.riskTier = riskTier
    self.lastScannedAt = lastScannedAt
  }
}

/// Stripped wire representation sent to the Go daemon in `enable` and `apply_rules`.
/// Preserves `dnsMode` (omitted when `.auto`) and omits all v6 graph/UI metadata.
struct WireRule: Codable, Equatable, Sendable {
  var target: String
  var kind: RuleKind
  var action: RuleAction
  var dnsMode: DNSMode?

  init(target: String, kind: RuleKind, action: RuleAction, dnsMode: DNSMode = .auto) {
    self.target = target
    self.kind = kind
    self.action = action
    self.dnsMode = (dnsMode == .auto) ? nil : dnsMode
  }

  init(from rule: RuleDTO) {
    self.target = rule.target
    self.kind = rule.kind
    self.action = rule.action
    self.dnsMode = (rule.dnsMode == .auto) ? nil : rule.dnsMode
  }

  private enum CodingKeys: String, CodingKey {
    case target, kind, action, dnsMode
  }

  func encode(to encoder: Encoder) throws {
    var c = encoder.container(keyedBy: CodingKeys.self)
    try c.encode(target, forKey: .target)
    try c.encode(kind, forKey: .kind)
    try c.encode(action, forKey: .action)
    if let dnsMode, dnsMode != .auto {
      try c.encode(dnsMode, forKey: .dnsMode)
    }
  }
}

enum RuleAction: String, Codable, CaseIterable, Sendable {
  case direct
  case vpn
  case block

  init(from decoder: Decoder) throws {
    let raw = try decoder.singleValueContainer().decode(String.self).lowercased()
    switch raw {
    case "direct":
      self = .direct
    case "block":
      self = .block
    case "vpn", "upstream":
      self = .vpn
    default:
      self = .direct
    }
  }
}

enum RuleKind: String, Codable, CaseIterable, Sendable {
  case domain
  case exact
  case wildcard
  case cidr
  case ip

  static func detect(for normalizedTarget: String) -> RuleKind {
    if normalizedTarget.contains("/") {
      return .cidr
    }
    var v4 = in_addr()
    var v6 = in6_addr()
    if inet_pton(AF_INET, normalizedTarget, &v4) == 1
      || inet_pton(AF_INET6, normalizedTarget, &v6) == 1
    {
      return .ip
    }
    if normalizedTarget.hasPrefix("*.") {
      return .wildcard
    }
    return .domain
  }
}

enum DNSMode: String, Codable, CaseIterable, Sendable {
  case auto
  case localDHCP
  case encrypted

  init(from decoder: Decoder) throws {
    let raw = try decoder.singleValueContainer().decode(String.self)
      .trimmingCharacters(in: .whitespacesAndNewlines)
      .lowercased()
    switch raw {
    case "localdhcp", "local_dhcp", "local", "dhcp":
      self = .localDHCP
    case "encrypted", "doh", "dot":
      self = .encrypted
    default:
      self = .auto
    }
  }
}

struct RuleDTO: Codable, Identifiable, Equatable, Sendable {
  var id: String
  var target: String
  var action: RuleAction
  var kind: RuleKind
  var enabled: Bool
  var group: String
  var dnsMode: DNSMode
  // v6 dependency-discovery fields (additive, backwards-compatible defaults)
  var origin: RuleOrigin
  var independentlyPinned: Bool
  var parentRuleIDs: [UUID]
  var sourceURL: String?
  var dismissedDependencies: [String]
  var dependencyMetadata: DependencyMetadata?

  init(
    id: String = UUID().uuidString,
    target: String,
    action: RuleAction = .direct,
    kind: RuleKind? = nil,
    enabled: Bool = true,
    group: String = "General",
    dnsMode: DNSMode = .auto,
    origin: RuleOrigin = .manual,
    independentlyPinned: Bool = true,
    parentRuleIDs: [UUID] = [],
    sourceURL: String? = nil,
    dismissedDependencies: [String] = [],
    dependencyMetadata: DependencyMetadata? = nil
  ) {
    self.id = id
    self.target = target
    self.action = action
    self.kind = kind ?? RuleKind.detect(for: target)
    self.enabled = enabled
    self.group = group
    self.dnsMode = dnsMode
    self.origin = origin
    self.independentlyPinned = independentlyPinned
    self.parentRuleIDs = parentRuleIDs
    self.sourceURL = sourceURL
    self.dismissedDependencies = dismissedDependencies
    self.dependencyMetadata = dependencyMetadata
  }

  private enum CodingKeys: String, CodingKey {
    case id, target, action, kind, enabled, group, dnsMode
    case origin, independentlyPinned, parentRuleIDs, sourceURL
    case dismissedDependencies, dependencyMetadata
  }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    if let idStr = try? c.decode(String.self, forKey: .id) {
      self.id = idStr
    } else if let uuid = try? c.decode(UUID.self, forKey: .id) {
      self.id = uuid.uuidString
    } else {
      self.id = UUID().uuidString
    }
    let rawTarget = try c.decode(String.self, forKey: .target)
    let decodedKind = try? c.decode(RuleKind.self, forKey: .kind)
    let parsed = RuleTargetNormalizer.parse(rawTarget, preserveExact: decodedKind == .exact)
    self.target = parsed?.target ?? rawTarget.lowercased()
    self.action = (try? c.decode(RuleAction.self, forKey: .action)) ?? .direct
    self.kind = decodedKind ?? parsed?.kind ?? RuleKind.detect(for: self.target)
    self.enabled = (try? c.decode(Bool.self, forKey: .enabled)) ?? true
    let decodedGroup = (try? c.decode(String.self, forKey: .group)) ?? "General"
    self.group = decodedGroup.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
      ? "General" : decodedGroup
    self.dnsMode = (try? c.decodeIfPresent(DNSMode.self, forKey: .dnsMode)) ?? .auto
    self.origin = (try? c.decodeIfPresent(RuleOrigin.self, forKey: .origin)) ?? .manual
    self.independentlyPinned =
      (try? c.decodeIfPresent(Bool.self, forKey: .independentlyPinned)) ?? true
    if let uuids = try? c.decodeIfPresent([UUID].self, forKey: .parentRuleIDs) {
      self.parentRuleIDs = uuids
    } else if let strs = try? c.decodeIfPresent([String].self, forKey: .parentRuleIDs) {
      self.parentRuleIDs = strs.compactMap { UUID(uuidString: $0) }
    } else {
      self.parentRuleIDs = []
    }
    self.sourceURL = try? c.decodeIfPresent(String.self, forKey: .sourceURL)
    self.dismissedDependencies =
      (try? c.decodeIfPresent([String].self, forKey: .dismissedDependencies)) ?? []
    self.dependencyMetadata =
      try? c.decodeIfPresent(DependencyMetadata.self, forKey: .dependencyMetadata)
  }

  /// Returns a copy with private metadata (`sourceURL`, `dismissedDependencies`, `dependencyMetadata`) redacted.
  func redactedForExport() -> RuleDTO {
    var copy = self
    copy.sourceURL = nil
    copy.dismissedDependencies = []
    copy.dependencyMetadata = nil
    return copy
  }
}

// MARK: - Target Normalization & Shared-CDN Advisory

struct NormalizedRuleTarget: Equatable, Sendable {
  let target: String
  let kind: RuleKind
}

enum RuleTargetNormalizer {
  static func normalize(_ input: String, preserveExact: Bool = false) -> String? {
    parse(input, preserveExact: preserveExact)?.target
  }

  static func parse(_ input: String, preserveExact: Bool = false) -> NormalizedRuleTarget? {
    if DomainNormalizer.containsBiDiControls(input) {
      return nil
    }
    var s = input.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    if s.isEmpty || s.count > 2048 || s.rangeOfCharacter(from: .controlCharacters) != nil {
      return nil
    }
    if s.contains("\\") { return nil }

    let explicitExact = s.hasPrefix("=")
    if explicitExact {
      s = String(s.dropFirst()).trimmingCharacters(in: .whitespacesAndNewlines)
      if s.isEmpty { return nil }
    }
    let forceExact = preserveExact || explicitExact

    if s.hasPrefix("http://") || s.hasPrefix("https://") {
      guard let extracted = extractHostFromURL(s) else { return nil }
      s = extracted
    }

    let pieces = s.split(separator: "/", omittingEmptySubsequences: false)
    if !pieces.isEmpty && pieces.count <= 2 {
      var ip = String(pieces[0])
      if ip.hasPrefix("[") && ip.hasSuffix("]") {
        ip = String(ip.dropFirst().dropLast())
      }
      var v4 = in_addr()
      var v6 = in6_addr()
      let bits =
        inet_pton(AF_INET, ip, &v4) == 1
        ? 32 : inet_pton(AF_INET6, ip, &v6) == 1 ? 128 : 0
      if bits > 0 {
        if pieces.count == 1 {
          return NormalizedRuleTarget(target: ip, kind: .ip)
        }
        if let n = Int(pieces[1]), n >= 0, n <= bits {
          return NormalizedRuleTarget(target: ip + "/" + String(n), kind: .cidr)
        }
        return nil
      }
    }

    let wild = s.hasPrefix("*.")
    if wild {
      if explicitExact { return nil }
      s = String(s.dropFirst(2))
    }
    if s.hasSuffix(".") { s.removeLast() }
    guard !s.contains("/"), !s.contains(":"), !s.contains("@"), !s.contains("%"),
      !s.contains("?"), !s.contains("#"), !s.contains("*"), !s.contains(" "),
      let host = URL(string: "https://" + s)?.host, host.utf8.count <= 253
    else { return nil }
    let labels = host.split(separator: ".", omittingEmptySubsequences: false)
    guard labels.count >= 2,
      labels.allSatisfy({ l in
        !l.isEmpty && l.utf8.count <= 63 && l.first != "-" && l.last != "-"
          && l.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
      }),
      !host.utf8.allSatisfy({ (48...57).contains($0) || $0 == 46 })
    else { return nil }

    if wild {
      return NormalizedRuleTarget(target: "*." + host, kind: .wildcard)
    }

    var finalHost = host
    if !forceExact && labels.count >= 3 && labels.first == "www" {
      finalHost = labels.dropFirst().joined(separator: ".")
    }
    return NormalizedRuleTarget(
      target: finalHost,
      kind: forceExact ? .exact : .domain
    )
  }

  private static func extractHostFromURL(_ rawURL: String) -> String? {
    let afterScheme: Substring
    if rawURL.hasPrefix("https://") {
      afterScheme = rawURL.dropFirst("https://".count)
    } else if rawURL.hasPrefix("http://") {
      afterScheme = rawURL.dropFirst("http://".count)
    } else {
      return nil
    }

    let authorityEnd =
      afterScheme.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) ?? afterScheme.endIndex
    let authority = String(afterScheme[..<authorityEnd])
    guard !authority.isEmpty, !authority.contains("@") else { return nil }

    if authority.hasPrefix("[") {
      guard let closeIdx = authority.firstIndex(of: "]") else { return nil }
      let inside = String(authority[authority.index(after: authority.startIndex)..<closeIdx])
      let rest = authority[authority.index(after: closeIdx)...]
      if !rest.isEmpty {
        guard rest.hasPrefix(":"), isValidPort(rest.dropFirst()) else { return nil }
      }
      return "[" + inside + "]"
    }

    if let colonIdx = authority.firstIndex(of: ":") {
      let rest = authority[authority.index(after: colonIdx)...]
      // Unbracketed IPv6 has multiple colons; host:port has a single colon and numeric port.
      if !rest.contains(":") {
        guard isValidPort(rest) else { return nil }
        return String(authority[..<colonIdx])
      }
    }

    return authority
  }

  private static func isValidPort(_ portSub: Substring) -> Bool {
    guard !portSub.isEmpty, portSub.allSatisfy({ $0 >= "0" && $0 <= "9" }),
      let port = Int(portSub), (1...65535).contains(port)
    else { return false }
    return true
  }
}

/// Backward-compatible facade delegating to `DomainClassifier`.
enum SharedCDNAdvisor {
  static func isSharedCDNCandidate(_ rule: RuleDTO) -> Bool {
    DomainClassifier.isSharedCDNCandidate(rule)
  }
}

// MARK: - Per-App Exclusion DTOs

enum AppMatchScope: String, Codable, CaseIterable, Sendable {
  case bundleTree

  init(from decoder: Decoder) throws {
    let raw = try decoder.singleValueContainer().decode(String.self)
      .trimmingCharacters(in: .whitespacesAndNewlines)
      .lowercased()
    switch raw {
    case "bundletree", "bundle_tree", "bundle":
      self = .bundleTree
    default:
      self = .bundleTree
    }
  }
}

struct ExcludedAppDTO: Codable, Identifiable, Equatable, Sendable {
  static let maxPerProfile = 32

  var id: String
  var enabled: Bool
  var displayName: String
  var bundleID: String
  var bundlePath: String
  var matchScope: AppMatchScope
  var teamID: String?
  var dnsMode: DNSMode
  var includeSubprocesses: Bool

  init(
    id: String = UUID().uuidString,
    enabled: Bool = true,
    displayName: String,
    bundleID: String,
    bundlePath: String,
    matchScope: AppMatchScope = .bundleTree,
    teamID: String? = nil,
    dnsMode: DNSMode = .auto,
    includeSubprocesses: Bool = true
  ) {
    self.id = id
    self.enabled = enabled
    self.displayName = displayName
    self.bundleID = bundleID
    self.bundlePath = bundlePath
    self.matchScope = matchScope
    self.teamID = teamID
    self.dnsMode = dnsMode
    self.includeSubprocesses = includeSubprocesses
  }

  private enum CodingKeys: String, CodingKey {
    case id, enabled, displayName, bundleID, bundlePath
    case matchScope, teamID, dnsMode, includeSubprocesses
  }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    if let idStr = try? c.decode(String.self, forKey: .id) {
      self.id = idStr
    } else if let uuid = try? c.decode(UUID.self, forKey: .id) {
      self.id = uuid.uuidString
    } else {
      self.id = UUID().uuidString
    }
    self.enabled = (try? c.decodeIfPresent(Bool.self, forKey: .enabled)) ?? true
    self.displayName = (try? c.decodeIfPresent(String.self, forKey: .displayName)) ?? ""
    self.bundleID = (try? c.decodeIfPresent(String.self, forKey: .bundleID)) ?? ""
    self.bundlePath = (try? c.decodeIfPresent(String.self, forKey: .bundlePath)) ?? ""
    self.matchScope = (try? c.decodeIfPresent(AppMatchScope.self, forKey: .matchScope)) ?? .bundleTree
    let rawTeam = try? c.decodeIfPresent(String.self, forKey: .teamID)
    self.teamID = rawTeam?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == true
      ? nil : rawTeam?.trimmingCharacters(in: .whitespacesAndNewlines)
    self.dnsMode = (try? c.decodeIfPresent(DNSMode.self, forKey: .dnsMode)) ?? .auto
    self.includeSubprocesses =
      (try? c.decodeIfPresent(Bool.self, forKey: .includeSubprocesses)) ?? true
  }
}

// MARK: - Profiles & Settings Persistence (with v0.6.0 -> v5 Migration)

struct ProfileModel: Codable, Identifiable, Equatable, Sendable {
  var id = UUID()
  var name = "Default"
  var rules: [RuleDTO] = []
  var excludedApps: [ExcludedAppDTO] = []

  init(
    id: UUID = UUID(),
    name: String = "Default",
    rules: [RuleDTO] = [],
    excludedApps: [ExcludedAppDTO] = []
  ) {
    self.id = id
    self.name = name
    self.rules = rules
    self.excludedApps = excludedApps
  }

  private enum CodingKeys: String, CodingKey {
    case id, name, rules, excludedApps
  }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    self.id = (try? c.decode(UUID.self, forKey: .id)) ?? UUID()
    self.name = (try? c.decode(String.self, forKey: .name)) ?? "Default"
    self.rules = (try? c.decode([RuleDTO].self, forKey: .rules)) ?? []
    self.excludedApps = (try? c.decodeIfPresent([ExcludedAppDTO].self, forKey: .excludedApps)) ?? []
  }
}

struct AppSettings: Codable, Equatable, Sendable {
  static let currentSchemaVersion = AppConstants.currentSchemaVersion

  var schemaVersion: Int = AppConstants.currentSchemaVersion
  var profiles: [ProfileModel] = [ProfileModel()]
  var selected: Int = 0
  var persian: Bool = true
  var strictUnlisted: Bool = false
  var blockDoH: Bool = true
  var launchAtLogin: Bool = false
  var autoEnableOnLaunch: Bool = false
  var directCanaryURL: String = "https://ipv4.icanhazip.com"
  var vpnCanaryURL: String = "https://api.ipify.org"
  var strictKillSwitch: Bool = false
  var customProxyPort: Int? = nil
  var customDoHURL: String? = nil
  var customDoTHost: String? = nil
  var customDoHBootstrapIP: String? = nil
  var keepDaemonOnQuit: Bool = false
  var vpnBypassDomains: [String] = []

  private enum CodingKeys: String, CodingKey {
    case schemaVersion, profiles, selected, persian, strictUnlisted, strict
    case blockDoH, launchAtLogin, autoEnableOnLaunch, directCanaryURL, vpnCanaryURL
    case strictKillSwitch, customProxyPort, customDoHURL, customDoTHost, customDoHBootstrapIP
    case keepDaemonOnQuit, vpnBypassDomains
  }

  init() {}

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    self.schemaVersion = (try? c.decode(Int.self, forKey: .schemaVersion)) ?? 1
    let decodedProfiles = (try? c.decode([ProfileModel].self, forKey: .profiles)) ?? []
    self.profiles = decodedProfiles.isEmpty ? [ProfileModel()] : decodedProfiles
    let sel = (try? c.decode(Int.self, forKey: .selected)) ?? 0
    self.selected = self.profiles.indices.contains(sel) ? sel : 0
    self.persian = (try? c.decode(Bool.self, forKey: .persian)) ?? true
    if let su = try? c.decode(Bool.self, forKey: .strictUnlisted) {
      self.strictUnlisted = su
    } else if let legacyStrict = try? c.decodeIfPresent(Bool.self, forKey: .strict) {
      self.strictUnlisted = legacyStrict
    }
    self.blockDoH = (try? c.decode(Bool.self, forKey: .blockDoH)) ?? true
    self.launchAtLogin = (try? c.decode(Bool.self, forKey: .launchAtLogin)) ?? false
    self.autoEnableOnLaunch = (try? c.decode(Bool.self, forKey: .autoEnableOnLaunch)) ?? false
    self.directCanaryURL =
      (try? c.decode(String.self, forKey: .directCanaryURL)) ?? "https://ipv4.icanhazip.com"
    self.vpnCanaryURL =
      (try? c.decode(String.self, forKey: .vpnCanaryURL)) ?? "https://api.ipify.org"
    self.strictKillSwitch = (try? c.decodeIfPresent(Bool.self, forKey: .strictKillSwitch)) ?? false
    self.customProxyPort = try? c.decodeIfPresent(Int.self, forKey: .customProxyPort)
    self.customDoHURL = try? c.decodeIfPresent(String.self, forKey: .customDoHURL)
    self.customDoTHost = try? c.decodeIfPresent(String.self, forKey: .customDoTHost)
    self.customDoHBootstrapIP = try? c.decodeIfPresent(String.self, forKey: .customDoHBootstrapIP)
    self.keepDaemonOnQuit = (try? c.decodeIfPresent(Bool.self, forKey: .keepDaemonOnQuit)) ?? false
    let decodedBypass = (try? c.decodeIfPresent([String].self, forKey: .vpnBypassDomains)) ?? []
    var seenBypass = Set<String>()
    self.vpnBypassDomains = decodedBypass.compactMap { raw in
      let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
      guard !trimmed.isEmpty, seenBypass.insert(trimmed).inserted else { return nil }
      return trimmed
    }

    if self.schemaVersion < 3 {
      migrateLegacyRulesToV3()
    }
    if self.schemaVersion < 4 {
      migrateToV4()
    }
    if self.schemaVersion < 5 {
      migrateToV5()
    }
    if self.schemaVersion < 6 {
      migrateToV6()
    }
  }

  func encode(to encoder: Encoder) throws {
    var c = encoder.container(keyedBy: CodingKeys.self)
    try c.encode(Self.currentSchemaVersion, forKey: .schemaVersion)
    try c.encode(profiles, forKey: .profiles)
    try c.encode(selected, forKey: .selected)
    try c.encode(persian, forKey: .persian)
    try c.encode(strictUnlisted, forKey: .strictUnlisted)
    try c.encode(blockDoH, forKey: .blockDoH)
    try c.encode(launchAtLogin, forKey: .launchAtLogin)
    try c.encode(autoEnableOnLaunch, forKey: .autoEnableOnLaunch)
    try c.encode(directCanaryURL, forKey: .directCanaryURL)
    try c.encode(vpnCanaryURL, forKey: .vpnCanaryURL)
    try c.encode(strictKillSwitch, forKey: .strictKillSwitch)
    try c.encodeIfPresent(customProxyPort, forKey: .customProxyPort)
    try c.encodeIfPresent(customDoHURL, forKey: .customDoHURL)
    try c.encodeIfPresent(customDoTHost, forKey: .customDoTHost)
    try c.encodeIfPresent(customDoHBootstrapIP, forKey: .customDoHBootstrapIP)
    try c.encode(keepDaemonOnQuit, forKey: .keepDaemonOnQuit)
    if !vpnBypassDomains.isEmpty {
      try c.encode(vpnBypassDomains, forKey: .vpnBypassDomains)
    }
  }

  private mutating func migrateToV4() {
    if let port = customProxyPort, !(1...65535).contains(port) {
      customProxyPort = nil
    }
    if let url = customDoHURL?.trimmingCharacters(in: .whitespacesAndNewlines) {
      customDoHURL = url.lowercased().hasPrefix("https://") ? url : nil
    } else {
      customDoHURL = nil
    }
    if let host = customDoTHost?.trimmingCharacters(in: .whitespacesAndNewlines), !host.isEmpty {
      customDoTHost = host
    } else {
      customDoTHost = nil
    }
    if let ip = customDoHBootstrapIP?.trimmingCharacters(in: .whitespacesAndNewlines), !ip.isEmpty {
      customDoHBootstrapIP = ip
    } else {
      customDoHBootstrapIP = nil
    }
  }

  private mutating func migrateToV5() {
    for pIdx in profiles.indices {
      var seenIDs = Set<String>()
      var seenPaths = Set<String>()
      var cleaned: [ExcludedAppDTO] = []
      cleaned.reserveCapacity(min(profiles[pIdx].excludedApps.count, ExcludedAppDTO.maxPerProfile))

      for app in profiles[pIdx].excludedApps {
        guard cleaned.count < ExcludedAppDTO.maxPerProfile else { break }
        let trimmedPath = app.bundlePath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedPath.isEmpty, trimmedPath.hasPrefix("/") else { continue }
        let lowerPath = trimmedPath.lowercased()
        if lowerPath == "/tmp" || lowerPath.hasPrefix("/tmp/")
          || lowerPath == "/var/tmp" || lowerPath.hasPrefix("/var/tmp/")
          || lowerPath == "/private/tmp" || lowerPath.hasPrefix("/private/tmp/")
          || lowerPath == "/private/var/tmp" || lowerPath.hasPrefix("/private/var/tmp/")
        {
          continue
        }
        guard !seenIDs.contains(app.id), !seenPaths.contains(lowerPath) else { continue }
        seenIDs.insert(app.id)
        seenPaths.insert(lowerPath)
        var copy = app
        copy.bundlePath = trimmedPath
        cleaned.append(copy)
      }
      profiles[pIdx].excludedApps = cleaned
    }
  }

  private mutating func migrateToV6() {
    for pIdx in profiles.indices {
      let validated = RuleGraphValidator.validate(profiles[pIdx].rules)
      profiles[pIdx].rules = validated.rules.map { rule in
        var r = rule
        if let rawURL = r.sourceURL {
          r.sourceURL = URLSanitizer.sanitize(rawURL)?.sanitized
        }
        if !r.dismissedDependencies.isEmpty {
          var seen = Set<String>()
          r.dismissedDependencies = r.dismissedDependencies.compactMap { raw in
            let bare = DomainNormalizer.stripWildcard(raw)
            guard !bare.isEmpty, seen.insert(bare).inserted else { return nil }
            return bare
          }
        }
        return r
      }
    }
  }

  private mutating func migrateLegacyRulesToV3() {
    for pIdx in profiles.indices {
      var upgraded = profiles[pIdx].rules.map { rule -> RuleDTO in
        var r = rule
        if r.kind == .exact && !r.target.hasPrefix("www.") {
          r.kind = .domain
        }
        return r
      }

      // Deduplicate redundant *.foo.com wildcard rules when an active .domain rule
      // for foo.com already exists with the same action and group.
      struct DomainKey: Hashable {
        let target: String
        let action: RuleAction
        let group: String
      }
      var domainKeys = Set<DomainKey>()
      for r in upgraded where r.kind == .domain && r.enabled {
        domainKeys.insert(DomainKey(target: r.target, action: r.action, group: r.group))
      }

      var seenDomainKeys = Set<DomainKey>()
      upgraded = upgraded.filter { r in
        if r.kind == .wildcard && r.target.hasPrefix("*.") {
          let bare = String(r.target.dropFirst(2))
          if domainKeys.contains(DomainKey(target: bare, action: r.action, group: r.group)) {
            return false
          }
        }
        if r.kind == .domain && r.enabled {
          let key = DomainKey(target: r.target, action: r.action, group: r.group)
          if !seenDomainKeys.insert(key).inserted {
            return false
          }
        }
        return true
      }

      profiles[pIdx].rules = upgraded
    }
  }
}

// MARK: - Preset Packs

struct PresetPack: Identifiable, Sendable {
  let id: String
  let groupKey: String
  let titleEn: String
  let titleFa: String
  let summaryEn: String
  let summaryFa: String
  let icon: String
  let targets: [String]
}

enum BuiltInPresets {
  static let packs: [PresetPack] = [
    PresetPack(
      id: "iran-banking",
      groupKey: "Banking",
      titleEn: "Iranian Banking & Payment",
      titleFa: "بانک‌ها و درگاه‌های پرداخت",
      summaryEn: "Payment gateways and major banking portals stay on your local IP.",
      summaryFa: "درگاه‌های شاپرک و سامانه‌های بانکی بدون قطع VPN با IP ایران باز می‌شوند.",
      icon: "creditcard",
      targets: [
        "shaparak.ir",
        "bmi.ir",
        "bankmellat.ir",
        "sb24.ir",
        "bpi.ir",
        "blubank.com",
        "zarinpal.com",
      ]
    ),
    PresetPack(
      id: "iran-gov",
      groupKey: "Government",
      titleEn: "Government & Public Services",
      titleFa: "سامانه‌های دولتی و خدمات عمومی",
      summaryEn: "Tax, social security, judicial, and national portal services.",
      summaryFa: "پنجره ملی خدمات، مالیات، تأمین اجتماعی، ثنا و پلیس من.",
      icon: "building.columns",
      targets: [
        "gov.ir",
        "adliran.ir",
        "tamin.ir",
        "epolice.ir",
      ]
    ),
    PresetPack(
      id: "iran-daily",
      groupKey: "Local Services",
      titleEn: "Everyday Local Apps & Shopping",
      titleFa: "سرویس‌های روزمره و خرید اینترنتی",
      summaryEn: "E-commerce, ride-hailing, food delivery, and classifieds.",
      summaryFa: "دیجی‌کالا، اسنپ، اسنپ‌فود، دیوار، ترب و تپسی.",
      icon: "cart",
      targets: [
        "digikala.com",
        "snapp.ir",
        "snappfood.ir",
        "divar.ir",
        "torob.com",
        "tapsi.ir",
      ]
    ),
    PresetPack(
      id: "iran-media",
      groupKey: "Media",
      titleEn: "Local Video & Streaming",
      titleFa: "پخش فیلم و رسانه داخلی",
      summaryEn: "Local streaming platforms and Persian web asset stores.",
      summaryFa: "آپارات، فیلیمو، نماوا، تلوبیون و سرویس‌های محتوای داخلی.",
      icon: "play.rectangle",
      targets: [
        "aparat.com",
        "filimo.com",
        "namava.ir",
        "telewebion.com",
      ]
    ),
    PresetPack(
      id: "lan-private",
      groupKey: "Local Network",
      titleEn: "Home & Office Private Networks",
      titleFa: "شبکه داخلی، مودم و روتر",
      summaryEn: "Keep local router pages, NAS devices, and office subnets direct.",
      summaryFa: "دسترسی مستقیم به صفحه مودم، پرینتر شبکه و سرورهای محلی.",
      icon: "house",
      targets: [
        "192.168.0.0/16",
        "10.0.0.0/8",
        "172.16.0.0/12",
      ]
    ),
  ]
}
