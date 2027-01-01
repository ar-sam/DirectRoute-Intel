import Foundation

private var failures = 0

private func check(_ cond: @autoclosure () -> Bool, _ message: String, line: Int = #line) {
  if !cond() {
    fputs("FAIL [line \(line)]: \(message)\n", stderr)
    failures += 1
  }
}

private func checkEqual<T: Equatable>(
  _ actual: T,
  _ expected: T,
  _ message: String,
  line: Int = #line
) {
  if actual != expected {
    fputs("FAIL [line \(line)]: \(message) — got \(actual), expected \(expected)\n", stderr)
    failures += 1
  }
}

@main
struct SwiftModelsTestRunner {
  static func main() throws {
    testRuleTargetNormalizer()
    testRuleKindAndDTO()
    testSharedCDNAdvisor()
    try testV060SettingsMigration()
    try testV4SettingsAndDNSMode()
    try testDaemonStatusV120Fields()
    try testV121BypassAndBlockAlert()
    try testV130ExcludedAppsAndMigration()
    try testV150StatusAndLocalization()
    testLocalization()

    if failures > 0 {
      fputs("SwiftModelsTests: \(failures) check(s) FAILED\n", stderr)
      exit(1)
    }
    print("SwiftModelsTests: ALL PASS")
  }

  private static func testRuleTargetNormalizer() {
    // Domain + Subdomains default normalization & URL extraction
    checkEqual(RuleTargetNormalizer.normalize("  Shaparak.IR. "), "shaparak.ir", "trim + lowercase + trailing dot")
    checkEqual(RuleTargetNormalizer.normalize("https://Bmi.IR/"), "bmi.ir", "https root URL stripping")
    checkEqual(RuleTargetNormalizer.normalize("http://example.com"), "example.com", "http root URL stripping")
    checkEqual(
      RuleTargetNormalizer.parse("https://www.youtube.com/watch?v=123"),
      NormalizedRuleTarget(target: "youtube.com", kind: .domain),
      "URL with path+query strips www. and defaults to .domain"
    )
    checkEqual(
      RuleTargetNormalizer.parse("https://www.youtube.com/watch?v=123", preserveExact: true),
      NormalizedRuleTarget(target: "www.youtube.com", kind: .exact),
      "URL with preserveExact keeps www. and returns .exact"
    )
    checkEqual(
      RuleTargetNormalizer.parse("https://example.com:8443/api/v1?x=1#top"),
      NormalizedRuleTarget(target: "example.com", kind: .domain),
      "URL with port, path, query, fragment normalized"
    )
    checkEqual(
      RuleTargetNormalizer.parse("www.myip.com"),
      NormalizedRuleTarget(target: "myip.com", kind: .domain),
      "strip leading www. on 3+ label domain"
    )
    checkEqual(
      RuleTargetNormalizer.parse("www.com"),
      NormalizedRuleTarget(target: "www.com", kind: .domain),
      "do not strip www. on 2-label domain"
    )
    checkEqual(
      RuleTargetNormalizer.parse("=www.myip.com"),
      NormalizedRuleTarget(target: "www.myip.com", kind: .exact),
      "= prefix forces exact without stripping www."
    )
    checkEqual(
      RuleTargetNormalizer.parse("=myip.com"),
      NormalizedRuleTarget(target: "myip.com", kind: .exact),
      "= prefix forces exact on 2-label domain"
    )
    checkEqual(
      RuleTargetNormalizer.parse("=https://www.youtube.com/watch?v=123"),
      NormalizedRuleTarget(target: "www.youtube.com", kind: .exact),
      "= prefix with URL keeps www. and returns .exact"
    )
    checkEqual(RuleTargetNormalizer.normalize("=*.example.com"), nil, "reject = combined with wildcard")
    checkEqual(RuleTargetNormalizer.normalize("https://example.com:99999/foo"), nil, "reject invalid port")
    checkEqual(RuleTargetNormalizer.normalize("https://example.com:abc/foo"), nil, "reject non-numeric port")
    checkEqual(RuleTargetNormalizer.normalize("https://user@example.com"), nil, "reject URL with userinfo")
    checkEqual(RuleTargetNormalizer.normalize("localhost"), nil, "reject single-label hostname")
    checkEqual(RuleTargetNormalizer.normalize("-bad.example.com"), nil, "reject leading hyphen label")
    checkEqual(RuleTargetNormalizer.normalize("bad\\host.com"), nil, "reject backslash")
    checkEqual(RuleTargetNormalizer.normalize(""), nil, "reject empty string")

    // Wildcards
    checkEqual(
      RuleTargetNormalizer.parse("*.Shaparak.ir"),
      NormalizedRuleTarget(target: "*.shaparak.ir", kind: .wildcard),
      "wildcard normalization"
    )
    checkEqual(RuleTargetNormalizer.normalize("*example.com"), nil, "reject malformed wildcard")
    checkEqual(RuleTargetNormalizer.normalize("a.*.example.com"), nil, "reject mid-label wildcard")

    // IPv4 & IPv4 CIDR
    checkEqual(
      RuleTargetNormalizer.parse("192.168.1.1"),
      NormalizedRuleTarget(target: "192.168.1.1", kind: .ip),
      "IPv4 host"
    )
    checkEqual(
      RuleTargetNormalizer.parse("192.168.0.0/16"),
      NormalizedRuleTarget(target: "192.168.0.0/16", kind: .cidr),
      "IPv4 CIDR"
    )
    checkEqual(RuleTargetNormalizer.normalize("10.0.0.0/33"), nil, "reject invalid IPv4 prefix > 32")

    // IPv6 & bracketed IPv6 CIDR
    checkEqual(RuleTargetNormalizer.normalize("[2001:db8::1]/64"), "2001:db8::1/64", "bracketed IPv6 CIDR")
    checkEqual(RuleTargetNormalizer.normalize("[::1]"), "::1", "bracketed IPv6 loopback")
    checkEqual(RuleTargetNormalizer.normalize("2001:DB8::/32"), "2001:db8::/32", "IPv6 CIDR lowercase")
    checkEqual(RuleTargetNormalizer.normalize("2001:db8::1/128"), "2001:db8::1/128", "IPv6 /128")
    checkEqual(RuleTargetNormalizer.normalize("[2001:db8::1]/129"), nil, "reject invalid IPv6 prefix > 128")

    // IDN punycode (both pre-encoded xn-- and Unicode IDN)
    checkEqual(RuleTargetNormalizer.normalize("xn--bcher-kva.example"), "xn--bcher-kva.example", "punycode passthrough")
    checkEqual(RuleTargetNormalizer.normalize("bücher.example"), "xn--bcher-kva.example", "Latin IDN to punycode")
    checkEqual(RuleTargetNormalizer.normalize("مثال.ایران"), "xn--mgbh0fb.xn--mgba3a4f16a", "Persian IDN to punycode")
    checkEqual(RuleTargetNormalizer.normalize("*.مثال.ایران"), "*.xn--mgbh0fb.xn--mgba3a4f16a", "wildcard Persian IDN to punycode")
  }

  private static func testRuleKindAndDTO() {
    checkEqual(RuleKind.detect(for: "shaparak.ir"), .domain, "detect bare domain as .domain")
    checkEqual(RuleKind.detect(for: "*.shaparak.ir"), .wildcard, "detect wildcard")
    checkEqual(RuleKind.detect(for: "192.168.1.1"), .ip, "detect IPv4")
    checkEqual(RuleKind.detect(for: "2001:db8::1"), .ip, "detect IPv6")
    checkEqual(RuleKind.detect(for: "2001:db8::1/64"), .cidr, "detect IPv6 CIDR")

    let json = """
    {
      "target": "[2001:DB8::1]/64",
      "action": "upstream",
      "group": "   "
    }
    """.data(using: .utf8)!
    do {
      let dto = try JSONDecoder().decode(RuleDTO.self, from: json)
      checkEqual(dto.target, "2001:db8::1/64", "RuleDTO normalizes target on decode")
      checkEqual(dto.action, .vpn, "RuleDTO migrates legacy 'upstream' action to .vpn")
      checkEqual(dto.kind, .cidr, "RuleDTO infers CIDR kind")
      checkEqual(dto.enabled, true, "RuleDTO defaults enabled=true")
      checkEqual(dto.group, "General", "RuleDTO falls back blank group to General")
    } catch {
      check(false, "RuleDTO decode threw: \(error)")
    }

    let exactJSON = """
    {
      "target": "www.myip.com",
      "action": "direct",
      "kind": "exact",
      "group": "General"
    }
    """.data(using: .utf8)!
    do {
      let dto = try JSONDecoder().decode(RuleDTO.self, from: exactJSON)
      checkEqual(dto.target, "www.myip.com", "explicit exact kind preserves www. on decode")
      checkEqual(dto.kind, .exact, "explicit exact kind preserved")
    } catch {
      check(false, "RuleDTO exact decode threw: \(error)")
    }
  }

  private static func testSharedCDNAdvisor() {
    check(SharedCDNAdvisor.isSharedCDNCandidate(RuleDTO(target: "digikala.com")), "digikala.com flagged as shared CDN")
    check(SharedCDNAdvisor.isSharedCDNCandidate(RuleDTO(target: "api.snapp.ir")), "subdomain of snapp.ir flagged")
    check(SharedCDNAdvisor.isSharedCDNCandidate(RuleDTO(target: "*.zarinpal.com")), "wildcard zarinpal.com flagged")
    check(SharedCDNAdvisor.isSharedCDNCandidate(RuleDTO(target: "cdn.example.org")), "cdn token flagged")
    check(SharedCDNAdvisor.isSharedCDNCandidate(RuleDTO(target: "app.workers.dev")), "workers.dev flagged")
    check(!SharedCDNAdvisor.isSharedCDNCandidate(RuleDTO(target: "shaparak.ir")), "shaparak.ir not flagged")
    check(!SharedCDNAdvisor.isSharedCDNCandidate(RuleDTO(target: "185.143.233.1", kind: .ip)), "IP rule not flagged")
    check(!SharedCDNAdvisor.isSharedCDNCandidate(RuleDTO(target: "192.168.0.0/16", kind: .cidr)), "CIDR rule not flagged")
  }

  private static func testV060SettingsMigration() throws {
    let legacyJSON = """
    {
      "profiles": [
        {
          "name": "Legacy",
          "rules": [
            { "target": "shaparak.ir", "action": "direct" },
            { "target": "api.github.com", "action": "upstream" }
          ]
        }
      ],
      "selected": 99,
      "persian": false,
      "strict": true
    }
    """.data(using: .utf8)!

    let decoded = try JSONDecoder().decode(AppSettings.self, from: legacyJSON)
    checkEqual(decoded.schemaVersion, 1, "missing schemaVersion defaults to 1 before re-encode")
    checkEqual(decoded.profiles.count, 1, "legacy profile preserved")
    checkEqual(decoded.profiles[0].name, "Legacy", "legacy profile name preserved")
    checkEqual(decoded.profiles[0].rules.count, 2, "legacy rules preserved")
    checkEqual(decoded.profiles[0].rules[0].action, .direct, "direct rule preserved")
    checkEqual(decoded.profiles[0].rules[0].kind, .domain, "legacy bare rule upgraded to .domain")
    checkEqual(decoded.profiles[0].rules[1].action, .vpn, "upstream rule migrated to .vpn")
    checkEqual(decoded.selected, 0, "out-of-bounds selected clamped to 0")
    checkEqual(decoded.persian, false, "persian flag preserved")
    checkEqual(decoded.strictUnlisted, true, "legacy 'strict' migrated to 'strictUnlisted'")
    checkEqual(decoded.blockDoH, true, "blockDoH defaults to true")
    checkEqual(decoded.launchAtLogin, false, "launchAtLogin defaults to false")
    checkEqual(decoded.autoEnableOnLaunch, false, "autoEnableOnLaunch defaults to false")
    checkEqual(decoded.directCanaryURL, "https://ipv4.icanhazip.com", "directCanaryURL default")
    checkEqual(decoded.vpnCanaryURL, "https://api.ipify.org", "vpnCanaryURL default")

    let reencodedData = try JSONEncoder().encode(decoded)
    let rawObj = try JSONSerialization.jsonObject(with: reencodedData) as? [String: Any]
    checkEqual(rawObj?["schemaVersion"] as? Int, 6, "re-encoded schemaVersion is 6")
    checkEqual(rawObj?["strictUnlisted"] as? Bool, true, "re-encoded strictUnlisted preserved")
    checkEqual(rawObj?["launchAtLogin"] as? Bool, false, "re-encoded launchAtLogin preserved")
    checkEqual(rawObj?["autoEnableOnLaunch"] as? Bool, false, "re-encoded autoEnableOnLaunch preserved")
    check(rawObj?["strict"] == nil, "legacy 'strict' key removed on re-encode")

    // v2 -> v3 migration: upgrade bare .exact rules to .domain, preserve www. exact, deduplicate *.foo.com pairs
    let v2JSON = """
    {
      "schemaVersion": 2,
      "profiles": [
        {
          "name": "v2",
          "rules": [
            { "target": "myip.com", "action": "direct", "kind": "exact", "enabled": true, "group": "General" },
            { "target": "*.myip.com", "action": "direct", "kind": "wildcard", "enabled": true, "group": "General" },
            { "target": "ipnumberia.com", "action": "direct", "kind": "exact", "enabled": true, "group": "General" },
            { "target": "rtl-theme.com", "action": "direct", "kind": "exact", "enabled": true, "group": "General" },
            { "target": "www.keepexact.com", "action": "direct", "kind": "exact", "enabled": true, "group": "General" },
            { "target": "digikala.com", "action": "direct", "kind": "exact", "enabled": true, "group": "Shop" },
            { "target": "*.digikala.com", "action": "vpn", "kind": "wildcard", "enabled": true, "group": "Shop" }
          ]
        }
      ]
    }
    """.data(using: .utf8)!
    let v2Decoded = try JSONDecoder().decode(AppSettings.self, from: v2JSON)
    let migratedRules = v2Decoded.profiles[0].rules
    checkEqual(migratedRules.count, 6, "v2->v3 deduplicated *.myip.com pair while keeping distinct-action *.digikala.com")
    checkEqual(migratedRules[0].kind, .domain, "myip.com upgraded from .exact to .domain")
    check(!migratedRules.contains(where: { $0.target == "*.myip.com" }), "redundant *.myip.com removed")
    checkEqual(migratedRules[1].kind, .domain, "ipnumberia.com upgraded to .domain")
    checkEqual(migratedRules[2].kind, .domain, "rtl-theme.com upgraded to .domain")
    checkEqual(migratedRules[3].target, "www.keepexact.com", "www. rule target preserved")
    checkEqual(migratedRules[3].kind, .exact, "www. .exact rule stays .exact")
    check(migratedRules.contains(where: { $0.target == "*.digikala.com" && $0.action == .vpn }), "different-action wildcard kept")

    // v3 decoding preserves intentional .exact rules and startup booleans
    let v3JSON = """
    {
      "schemaVersion": 3,
      "launchAtLogin": true,
      "autoEnableOnLaunch": true,
      "profiles": [
        {
          "name": "v3",
          "rules": [
            { "target": "myip.com", "action": "direct", "kind": "exact", "enabled": true, "group": "General" }
          ]
        }
      ]
    }
    """.data(using: .utf8)!
    let v3Decoded = try JSONDecoder().decode(AppSettings.self, from: v3JSON)
    checkEqual(v3Decoded.launchAtLogin, true, "v3 launchAtLogin decoded")
    checkEqual(v3Decoded.autoEnableOnLaunch, true, "v3 autoEnableOnLaunch decoded")
    checkEqual(v3Decoded.profiles[0].rules[0].kind, .exact, "v3 intentional .exact rule is not overwritten")

    // BuiltInPresets uses clean single-entry domains without *. pairs
    let banking = BuiltInPresets.packs.first(where: { $0.id == "iran-banking" })
    check(banking != nil, "iran-banking preset exists")
    check(banking?.targets.contains("shaparak.ir") == true, "iran-banking contains shaparak.ir")
    check(banking?.targets.contains("*.shaparak.ir") == false, "iran-banking has no redundant *.shaparak.ir")

    // Empty profiles fallback
    let emptyProfilesJSON = #"{"profiles":[]}"#.data(using: .utf8)!
    let emptyDecoded = try JSONDecoder().decode(AppSettings.self, from: emptyProfilesJSON)
    checkEqual(emptyDecoded.profiles.count, 1, "empty profiles falls back to default profile")
  }

  private static func testV4SettingsAndDNSMode() throws {
    // RuleDTO dnsMode decoding & defaults
    let defaultModeJSON = #"{"target":"shaparak.ir","action":"direct"}"#.data(using: .utf8)!
    let defaultModeDTO = try JSONDecoder().decode(RuleDTO.self, from: defaultModeJSON)
    checkEqual(defaultModeDTO.dnsMode, .auto, "missing dnsMode defaults to .auto")

    let localModeJSON = #"{"target":"intranet.local","action":"direct","dnsMode":"local_dhcp"}"#.data(using: .utf8)!
    let localModeDTO = try JSONDecoder().decode(RuleDTO.self, from: localModeJSON)
    checkEqual(localModeDTO.dnsMode, .localDHCP, "local_dhcp alias decodes to .localDHCP")

    let encModeJSON = #"{"target":"api.example.com","action":"direct","dnsMode":"DoH"}"#.data(using: .utf8)!
    let encModeDTO = try JSONDecoder().decode(RuleDTO.self, from: encModeJSON)
    checkEqual(encModeDTO.dnsMode, .encrypted, "DoH alias decodes to .encrypted")

    let unknownModeJSON = #"{"target":"example.com","action":"direct","dnsMode":"bogus"}"#.data(using: .utf8)!
    let unknownModeDTO = try JSONDecoder().decode(RuleDTO.self, from: unknownModeJSON)
    checkEqual(unknownModeDTO.dnsMode, .auto, "unknown dnsMode falls back to .auto")

    // v3 -> v4 migration sanitizes invalid customProxyPort / non-https customDoHURL and trims whitespace
    let v3InvalidJSON = """
    {
      "schemaVersion": 3,
      "strictKillSwitch": true,
      "keepDaemonOnQuit": true,
      "customProxyPort": 70000,
      "customDoHURL": "http://1.1.1.1/dns-query",
      "customDoTHost": "  dns.quad9.net  ",
      "customDoHBootstrapIP": "   ",
      "profiles": [
        {
          "name": "v3",
          "rules": [
            { "target": "shaparak.ir", "action": "direct", "kind": "domain" }
          ]
        }
      ]
    }
    """.data(using: .utf8)!
    let v3Migrated = try JSONDecoder().decode(AppSettings.self, from: v3InvalidJSON)
    checkEqual(v3Migrated.strictKillSwitch, true, "v3->v4 preserves strictKillSwitch")
    checkEqual(v3Migrated.keepDaemonOnQuit, true, "v3->v4 preserves keepDaemonOnQuit")
    checkEqual(v3Migrated.customProxyPort, nil, "v3->v4 clears out-of-range customProxyPort")
    checkEqual(v3Migrated.customDoHURL, nil, "v3->v4 clears non-HTTPS customDoHURL")
    checkEqual(v3Migrated.customDoTHost, "dns.quad9.net", "v3->v4 trims customDoTHost")
    checkEqual(v3Migrated.customDoHBootstrapIP, nil, "v3->v4 clears blank customDoHBootstrapIP")
    checkEqual(v3Migrated.profiles[0].rules[0].dnsMode, .auto, "v3->v4 defaults rule dnsMode to .auto")

    // v4 round-trip preserves valid values
    let v4JSON = """
    {
      "schemaVersion": 4,
      "strictKillSwitch": true,
      "keepDaemonOnQuit": false,
      "customProxyPort": 10808,
      "customDoHURL": "https://1.1.1.1/dns-query",
      "customDoTHost": "cloudflare-dns.com",
      "customDoHBootstrapIP": "1.1.1.1",
      "profiles": [
        {
          "name": "v4",
          "rules": [
            { "target": "bank.ir", "action": "direct", "kind": "domain", "dnsMode": "localDHCP" },
            { "target": "github.com", "action": "direct", "kind": "domain", "dnsMode": "encrypted" }
          ]
        }
      ]
    }
    """.data(using: .utf8)!
    let v4Decoded = try JSONDecoder().decode(AppSettings.self, from: v4JSON)
    checkEqual(v4Decoded.schemaVersion, 4, "v4 schemaVersion decoded before re-encode")
    checkEqual(v4Decoded.customProxyPort, 10808, "v4 valid customProxyPort preserved")
    checkEqual(v4Decoded.customDoHURL, "https://1.1.1.1/dns-query", "v4 valid customDoHURL preserved")
    checkEqual(v4Decoded.customDoTHost, "cloudflare-dns.com", "v4 customDoTHost preserved")
    checkEqual(v4Decoded.customDoHBootstrapIP, "1.1.1.1", "v4 customDoHBootstrapIP preserved")
    checkEqual(v4Decoded.profiles[0].rules[0].dnsMode, .localDHCP, "v4 localDHCP preserved")
    checkEqual(v4Decoded.profiles[0].rules[1].dnsMode, .encrypted, "v4 encrypted preserved")

    let v4Reencoded = try JSONEncoder().encode(v4Decoded)
    let v4Redecoded = try JSONDecoder().decode(AppSettings.self, from: v4Reencoded)
    checkEqual(v4Redecoded.customProxyPort, 10808, "v4 round-trip customProxyPort")
    checkEqual(v4Redecoded.customDoHURL, "https://1.1.1.1/dns-query", "v4 round-trip customDoHURL")
    checkEqual(v4Redecoded.profiles[0].rules[1].dnsMode, .encrypted, "v4 round-trip dnsMode")
  }

  private static func testDaemonStatusV120Fields() throws {
    // Backwards compatibility: older daemon omitting v1.2.0 fields
    let oldStatusJSON = #"{"state":"armed","enabled":true,"ruleCount":3}"#.data(using: .utf8)!
    let oldStatus = try JSONDecoder().decode(DaemonStatus.self, from: oldStatusJSON)
    checkEqual(oldStatus.state, .armed, "old status state")
    checkEqual(oldStatus.encryptedDNSDegraded, false, "omitted encryptedDNSDegraded defaults false")
    checkEqual(oldStatus.strictKillSwitch, false, "omitted strictKillSwitch defaults false")
    checkEqual(oldStatus.transitionGraceActive, false, "omitted transitionGraceActive defaults false")
    checkEqual(oldStatus.dnsWarning, nil, "omitted dnsWarning defaults nil")

    // v1.2.0 daemon status with new fields and retrying state
    let newStatusJSON = """
    {
      "state": "retrying",
      "enabled": true,
      "daemonVersion": "1.2.0",
      "encryptedDNSDegraded": true,
      "strictKillSwitch": true,
      "transitionGraceActive": true,
      "dnsWarning": "Encrypted DNS degraded"
    }
    """.data(using: .utf8)!
    let newStatus = try JSONDecoder().decode(DaemonStatus.self, from: newStatusJSON)
    checkEqual(newStatus.state, .retrying, "retrying state decoded")
    checkEqual(newStatus.daemonVersion, "1.2.0", "daemonVersion 1.2.0 decoded")
    checkEqual(newStatus.encryptedDNSDegraded, true, "encryptedDNSDegraded decoded")
    checkEqual(newStatus.strictKillSwitch, true, "strictKillSwitch decoded")
    checkEqual(newStatus.transitionGraceActive, true, "transitionGraceActive decoded")
    checkEqual(newStatus.dnsWarning, "Encrypted DNS degraded", "dnsWarning decoded")
  }

  private static func testV121BypassAndBlockAlert() throws {
    // AppSettings schema v4 compatibility with vpnBypassDomains
    let settingsJSON = """
    {
      "schemaVersion": 4,
      "strictKillSwitch": true,
      "vpnBypassDomains": ["  VPN.Example.com ", "vpn.example.com", "", "us.v2server.arthemis1994.com"]
    }
    """.data(using: .utf8)!
    let decodedSettings = try JSONDecoder().decode(AppSettings.self, from: settingsJSON)
    checkEqual(
      decodedSettings.vpnBypassDomains,
      ["vpn.example.com", "us.v2server.arthemis1994.com"],
      "vpnBypassDomains normalized and deduplicated"
    )
    let reencoded = try JSONEncoder().encode(decodedSettings)
    let redecoded = try JSONDecoder().decode(AppSettings.self, from: reencoded)
    checkEqual(redecoded.vpnBypassDomains.count, 2, "vpnBypassDomains round-trip preserved")

    // DaemonStatus vpnBlockAlert optional decoding
    let noAlert = try JSONDecoder().decode(DaemonStatus.self, from: #"{"state":"armed"}"#.data(using: .utf8)!)
    checkEqual(noAlert.vpnBlockAlert, nil, "omitted vpnBlockAlert defaults nil")

    let alertJSON = """
    {
      "state": "armed",
      "daemonVersion": "1.2.1",
      "vpnBlockAlert": {
        "pid": 4321,
        "procPath": "/Library/Application Support/OpenVPN Connect/ovpnagent",
        "domain": "us.v2server.arthemis1994.com",
        "dstIP": "100.126.0.215",
        "reason": "hook_b1_fakeip_route",
        "timestamp": "2026-12-23T08:30:00Z"
      }
    }
    """.data(using: .utf8)!
    let withAlert = try JSONDecoder().decode(DaemonStatus.self, from: alertJSON)
    checkEqual(withAlert.daemonVersion, "1.2.1", "daemonVersion 1.2.1 decoded")
    checkEqual(withAlert.vpnBlockAlert?.pid, 4321, "vpnBlockAlert pid decoded")
    checkEqual(withAlert.vpnBlockAlert?.domain, "us.v2server.arthemis1994.com", "vpnBlockAlert domain decoded")
    checkEqual(withAlert.vpnBlockAlert?.dstIP, "100.126.0.215", "vpnBlockAlert dstIP decoded")
    checkEqual(withAlert.vpnBlockAlert?.reason, "hook_b1_fakeip_route", "vpnBlockAlert reason decoded")
  }

  private static func testV130ExcludedAppsAndMigration() throws {
    // v4 -> v5 migration: existing profiles get empty excludedApps by default
    let v4JSON = """
    {
      "schemaVersion": 4,
      "profiles": [
        {
          "name": "Default",
          "rules": [
            { "target": "shaparak.ir", "action": "direct", "kind": "domain" }
          ]
        }
      ]
    }
    """.data(using: .utf8)!
    let v4Migrated = try JSONDecoder().decode(AppSettings.self, from: v4JSON)
    checkEqual(v4Migrated.profiles[0].excludedApps, [], "v4->v5 defaults excludedApps to empty array")
    let reencoded = try JSONEncoder().encode(v4Migrated)
    let raw = try JSONSerialization.jsonObject(with: reencoded) as? [String: Any]
    checkEqual(raw?["schemaVersion"] as? Int, 6, "v4->v6 re-encodes schemaVersion as 6")

    // ExcludedAppDTO round-trip encoding/decoding
    let dto = ExcludedAppDTO(
      id: "app-chrome-1",
      enabled: true,
      displayName: "Google Chrome",
      bundleID: "com.google.Chrome",
      bundlePath: "/Applications/Google Chrome.app",
      matchScope: .bundleTree,
      teamID: "EQHXZ8M8AV",
      dnsMode: .encrypted,
      includeSubprocesses: true
    )
    let dtoData = try JSONEncoder().encode(dto)
    let dtoDecoded = try JSONDecoder().decode(ExcludedAppDTO.self, from: dtoData)
    checkEqual(dtoDecoded, dto, "ExcludedAppDTO round-trip")

    // v5 migration enforces 32-app cap & strips /tmp paths and duplicates
    var oversizedApps: [ExcludedAppDTO] = [
      ExcludedAppDTO(
        id: "bad-tmp",
        displayName: "TmpApp",
        bundleID: "com.test.tmp",
        bundlePath: "/tmp/TmpApp.app"
      ),
      ExcludedAppDTO(
        id: "bad-rel",
        displayName: "RelApp",
        bundleID: "com.test.rel",
        bundlePath: "Applications/RelApp.app"
      ),
    ]
    for i in 0..<40 {
      oversizedApps.append(
        ExcludedAppDTO(
          id: "app-\(i)",
          displayName: "App \(i)",
          bundleID: "com.test.app\(i)",
          bundlePath: "/Applications/App\(i).app"
        )
      )
    }
    var cappedSettings = AppSettings()
    cappedSettings.profiles[0].excludedApps = oversizedApps
    let cappedData = try JSONEncoder().encode(cappedSettings)
    var cappedRaw = try JSONSerialization.jsonObject(with: cappedData) as! [String: Any]
    cappedRaw["schemaVersion"] = 4
    let downgradedData = try JSONSerialization.data(withJSONObject: cappedRaw)
    let sanitized = try JSONDecoder().decode(AppSettings.self, from: downgradedData)
    checkEqual(sanitized.profiles[0].excludedApps.count, 32, "v5 migration enforces 32-app cap")
    check(
      !sanitized.profiles[0].excludedApps.contains(where: { $0.id == "bad-tmp" }),
      "v5 migration drops /tmp path"
    )
    check(
      !sanitized.profiles[0].excludedApps.contains(where: { $0.id == "bad-rel" }),
      "v5 migration drops relative path"
    )

    // ExcludedAppRuntimeStatus exact Go JSON keys
    let statusJSON = """
    {
      "state": "armed",
      "daemonVersion": "1.3.0",
      "excludedAppStatuses": [
        {
          "appID": "app-chrome-1",
          "state": "running",
          "activePIDs": [101, 202, 303],
          "directFlows": 14,
          "mruHits": 98,
          "mruMisses": 2,
          "lastError": ""
        },
        {
          "appID": "app-missing",
          "state": "missing",
          "activePIDs": [],
          "directFlows": 0,
          "mruHits": 0,
          "mruMisses": 0,
          "lastError": "bundle not found"
        }
      ]
    }
    """.data(using: .utf8)!
    let statusDecoded = try JSONDecoder().decode(DaemonStatus.self, from: statusJSON)
    checkEqual(statusDecoded.excludedAppStatuses?.count, 2, "excludedAppStatuses decoded")
    let first = statusDecoded.excludedAppStatuses?[0]
    checkEqual(first?.appID, "app-chrome-1", "appID decoded")
    checkEqual(first?.state, .running, "state running decoded")
    checkEqual(first?.activePIDs, [101, 202, 303], "activePIDs decoded")
    checkEqual(first?.directFlows, 14, "directFlows decoded")
    checkEqual(first?.mruHits, 98, "mruHits decoded")
    checkEqual(first?.mruMisses, 2, "mruMisses decoded")
    checkEqual(first?.lastError, nil, "empty lastError normalized to nil")
    let second = statusDecoded.excludedAppStatuses?[1]
    checkEqual(second?.state, .missing, "state missing decoded")
    checkEqual(second?.lastError, "bundle not found", "non-empty lastError preserved")

    // AppDiscovery validation rejects /tmp and Safari.app
    check(AppDiscovery.isForbiddenTempPath("/tmp/Fake.app"), "reject /tmp path")
    check(AppDiscovery.isForbiddenTempPath("/private/var/tmp/Fake.app"), "reject /private/var/tmp path")
    check(!AppDiscovery.isForbiddenTempPath("/Applications/Google Chrome.app"), "allow /Applications path")
    check(
      AppDiscovery.isSafari(bundleID: "com.apple.Safari", path: "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app"),
      "detect Safari by bundleID"
    )
    check(
      AppDiscovery.isSafari(bundleID: "", path: "/Applications/Safari.app"),
      "detect Safari by path suffix"
    )
    checkEqual(
      AppDiscovery.canonicalizeAndValidate(path: "/tmp/SomeApp.app"),
      .failure(.tempDirectory),
      "canonicalizeAndValidate rejects /tmp"
    )
    checkEqual(
      AppDiscovery.canonicalizeAndValidate(path: "relative/App.app"),
      .failure(.relativePath),
      "canonicalizeAndValidate rejects relative path"
    )
  }

  private static func testV150StatusAndLocalization() throws {
    // Backward compatibility: older daemon JSON omitting v1.5.0 fields
    let oldJSON = #"{"state":"armed","enabled":true,"ruleCount":2}"#.data(using: .utf8)!
    let oldStatus = try JSONDecoder().decode(DaemonStatus.self, from: oldJSON)
    checkEqual(oldStatus.vpnStalled, false, "omitted vpnStalled defaults false")
    checkEqual(oldStatus.reconnectPauseActive, false, "omitted reconnectPauseActive defaults false")
    checkEqual(oldStatus.reconnectPauseRemainingSec, nil, "omitted reconnectPauseRemainingSec defaults nil")

    // v1.5.0 status with advisory vpnStalled and active ReconnectPause countdown
    let v150JSON = """
    {
      "state": "armed",
      "enabled": true,
      "daemonVersion": "1.5.0",
      "vpnStalled": true,
      "reconnectPauseActive": true,
      "reconnectPauseRemainingSec": 42
    }
    """.data(using: .utf8)!
    let v150Status = try JSONDecoder().decode(DaemonStatus.self, from: v150JSON)
    checkEqual(v150Status.vpnStalled, true, "vpnStalled decoded true")
    checkEqual(v150Status.reconnectPauseActive, true, "reconnectPauseActive decoded true")
    checkEqual(v150Status.reconnectPauseRemainingSec, 42, "reconnectPauseRemainingSec decoded 42")

    // v1.5.0 status with inactive pause and absent remaining seconds
    let inactiveJSON = """
    {
      "state": "armed",
      "vpnStalled": false,
      "reconnectPauseActive": false
    }
    """.data(using: .utf8)!
    let inactiveStatus = try JSONDecoder().decode(DaemonStatus.self, from: inactiveJSON)
    checkEqual(inactiveStatus.vpnStalled, false, "vpnStalled decoded false")
    checkEqual(inactiveStatus.reconnectPauseActive, false, "reconnectPauseActive decoded false")
    checkEqual(inactiveStatus.reconnectPauseRemainingSec, nil, "missing reconnectPauseRemainingSec decoded nil")

    // Q4 localization strings (ASCII digits, neutral tone, ZWNJ)
    checkEqual(
      L10n.vpnStalledAdvisory(fa: true),
      "تونل VPN پاسخ نمی‌دهد (بی‌صدا) — دوباره متصل شوید",
      "Persian vpnStalled advisory text"
    )
    checkEqual(
      L10n.vpnStalledAdvisory(fa: false),
      "VPN tunnel stalled (no incoming traffic) — reconnect VPN",
      "English vpnStalled advisory text"
    )
    checkEqual(
      L10n.reconnectPauseActiveMessage(remainingSec: 42, fa: true),
      "پنجره اتصال مجدد VPN فعال است (42s)",
      "Persian ReconnectPause countdown text"
    )
    checkEqual(
      L10n.reconnectPauseActiveMessage(remainingSec: 42, fa: false),
      "VPN Reconnect Window active (42s)",
      "English ReconnectPause countdown text"
    )
    checkEqual(
      L10n.reconnectVPNButtonLabel(fa: true),
      "اتصال مجدد VPN (60 ثانیه)",
      "Persian ReconnectPause button label uses ASCII 60"
    )
    checkEqual(
      L10n.reconnectVPNButtonLabel(fa: false),
      "Reconnect VPN (60s)",
      "English ReconnectPause button label"
    )
  }

  private static func testLocalization() {
    checkEqual(L10n.actionLabel(.direct, fa: false), "Direct", "English direct label")
    checkEqual(L10n.actionLabel(.vpn, fa: true), "فقط از VPN", "Persian vpn label")
    checkEqual(L10n.kindLabel(.domain, fa: false), "Domain + Subdomains", "English domain kind label")
    checkEqual(L10n.kindLabel(.domain, fa: true), "دامنه و زیردامنه‌ها", "Persian domain kind label")
    checkEqual(L10n.kindLabel(.exact, fa: false), "Exact Only", "English exact kind label")
    checkEqual(L10n.kindLabel(.exact, fa: true), "فقط دقیق", "Persian exact kind label")
    checkEqual(L10n.vpnKindLabel(.happTun, fa: false), "Happ TUN", "Happ TUN label")
    checkEqual(L10n.vpnKindLabel(.amnezia, fa: false), "AmneziaVPN", "AmneziaVPN label")
    checkEqual(L10n.groupLabel("Banking", fa: true), "بانک و پرداخت", "Persian group label")
  }
}
