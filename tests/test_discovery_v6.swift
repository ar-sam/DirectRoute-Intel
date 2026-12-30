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
struct DiscoveryV6TestRunner {
  static func main() throws {
    testDomainNormalizerAndBiDi()
    testPSLResolver()
    testDomainClassifierAndRTLFix()
    testURLSanitizer()
    testRuleGraphValidator()
    testRuleCompilerAndEffectiveEnabled()
    testWireRuleFrameSizeWorstCase()
    try testV5ToV6MigrationAndNewerSchemaRefusal()
    testStaticScannerHTMLCSSXXEWAF()
    testOfflineRuleAuditor()
    testBatchScannerThreeWayDiff()
    try testDaemonContractDecoding()

    if failures > 0 {
      fputs("DiscoveryV6Tests: \(failures) check(s) FAILED\n", stderr)
      exit(1)
    }
    print("DiscoveryV6Tests: ALL PASS")
  }

  private static func testDomainNormalizerAndBiDi() {
    checkEqual(DomainNormalizer.canonicalizeDomain("  RTL-Theme.COM. "), "rtl-theme.com", "canonicalize lowercase & trailing dot")
    checkEqual(DomainNormalizer.canonicalizeDomain("example.com..."), "example.com", "strip multiple trailing dots")
    checkEqual(DomainNormalizer.canonicalizeDomain("bücher.example"), "xn--bcher-kva.example", "punycode Latin IDN")
    checkEqual(DomainNormalizer.canonicalizeDomain("*.example.com"), nil, "canonicalizeDomain rejects wildcard")
    checkEqual(DomainNormalizer.canonicalizeHostOrWildcard("*.Example.COM."), "*.example.com", "canonicalizeHostOrWildcard accepts wildcard")

    // BiDi control characters must be rejected
    let bidiSamples = [
      "evil\u{202E}moc.elpmas",
      "\u{202A}example.com",
      "example\u{2066}.com",
      "example\u{2069}.com",
      "example\u{200E}.com",
      "example\u{200F}.com",
    ]
    for s in bidiSamples {
      check(DomainNormalizer.containsBiDiControls(s), "detects BiDi in \(s.debugDescription)")
      checkEqual(DomainNormalizer.canonicalizeDomain(s), nil, "DomainNormalizer rejects BiDi")
      checkEqual(RuleTargetNormalizer.parse(s), nil, "RuleTargetNormalizer rejects BiDi")
    }
  }

  private static func testPSLResolver() {
    checkEqual(PSLResolver.registrableDomain(of: "static.bank.co.ir"), "bank.co.ir", "multi-label .co.ir")
    checkEqual(PSLResolver.registrableDomain(of: "portal.uni.ac.ir"), "uni.ac.ir", "multi-label .ac.ir")
    checkEqual(PSLResolver.registrableDomain(of: "tax.my.gov.ir"), "my.gov.ir", "multi-label .gov.ir")
    checkEqual(PSLResolver.registrableDomain(of: "dl.rtlcdn.com"), "rtlcdn.com", "standard .com")
    checkEqual(PSLResolver.registrableDomain(of: "sub.example.co.uk"), "example.co.uk", "multi-label .co.uk")
    check(PSLResolver.isIranianPrivateSuffix("bucket.arvanstorage.ir"), "arvanstorage.ir is Iranian private suffix")
    check(PSLResolver.isIranianPrivateSuffix("myapp.liara.space"), "liara.space is Iranian private suffix")
    check(PSLResolver.isPrivateMultiTenantSuffix("app.pages.dev"), "pages.dev is private multi-tenant")
    check(!PSLResolver.isPrivateMultiTenantSuffix("rtlcdn.com"), "rtlcdn.com is NOT private multi-tenant")
  }

  private static func testDomainClassifierAndRTLFix() {
    // Crucial fix: rtlcdn.com for rtl-theme.com is dedicatedSisterAsset, NOT shared CDN
    let rtlAsset = DomainClassifier.classify("dl.rtlcdn.com", parentHost: "rtl-theme.com")
    checkEqual(rtlAsset.tier, .dedicatedSisterAsset, "dl.rtlcdn.com for rtl-theme.com is dedicatedSisterAsset")
    checkEqual(rtlAsset.suggestedTarget, "rtlcdn.com", "collapsed to rtlcdn.com")
    checkEqual(rtlAsset.suggestedKind, .domain, "suggested kind is .domain")
    checkEqual(rtlAsset.preselected, true, "dedicated sister preselected")
    checkEqual(rtlAsset.lockExact, false, "dedicated sister not locked to exact")

    // SharedCDNAdvisor facade must NOT flag rtl-theme.com or rtlcdn.com
    check(!SharedCDNAdvisor.isSharedCDNCandidate(RuleDTO(target: "rtl-theme.com")), "rtl-theme.com not flagged as shared CDN")
    check(!SharedCDNAdvisor.isSharedCDNCandidate(RuleDTO(target: "rtlcdn.com")), "rtlcdn.com not flagged as shared CDN")
    check(SharedCDNAdvisor.isSharedCDNCandidate(RuleDTO(target: "bucket.arvanstorage.ir")), "arvanstorage.ir flagged as shared CDN")

    // Iranian private storage locked to .exact, unchecked
    let arvan = DomainClassifier.classify("bucket.arvanstorage.ir", parentHost: "example.ir")
    checkEqual(arvan.tier, .sharedMultiTenantInfra, "bucket.arvanstorage.ir is sharedMultiTenantInfra")
    checkEqual(arvan.suggestedTarget, "bucket.arvanstorage.ir", "keeps exact host")
    checkEqual(arvan.suggestedKind, .exact, "locked to .exact")
    checkEqual(arvan.lockExact, true, "lockExact == true")
    checkEqual(arvan.preselected, false, "unchecked by default")

    // Excluded keep on VPN
    for excluded in ["t.me", "telegram.org", "instagram.com", "fb.com", "facebook.com", "twitter.com", "x.com", "linkedin.com", "www.googletagmanager.com", "google-analytics.com"] {
      let c = DomainClassifier.classify(excluded, parentHost: "rtl-theme.com")
      checkEqual(c.tier, .excludedKeepOnVPN, "\(excluded) is excludedKeepOnVPN")
      checkEqual(c.preselected, false, "\(excluded) is not preselected")
    }

    // Payment gateway
    let pay = DomainClassifier.classify("api.zarinpal.com", parentHost: "shop.ir")
    checkEqual(pay.tier, .paymentGateway, "zarinpal.com is paymentGateway")
    checkEqual(pay.preselected, false, "payment gateway unchecked by default")
  }

  private static func testURLSanitizer() {
    let r1 = URLSanitizer.sanitize("https://user:pass@www.rtl-theme.com/category/wp/?order=DESC&token=abc#top")
    checkEqual(r1?.sanitized, "https://www.rtl-theme.com/category/wp/", "strips userinfo, query, fragment")
    checkEqual(r1?.hasHighEntropyToken, false, "normal path not flagged as high entropy")

    let r2 = URLSanitizer.sanitize("https://example.com/reset/550e8400-e29b-41d4-a716-446655440000/confirm")
    checkEqual(r2?.hasHighEntropyToken, true, "UUID segment flagged")

    let syntheticJWT = ["eyJ0eXAiOiJKV1Qi", "eyJzdWIiOiIxMjM0NTYifQ", "c2lnbmF0dXJlX3NhbXBsZQ"].joined(separator: ".")
    let r3 = URLSanitizer.sanitize("https://example.com/auth/\(syntheticJWT)")
    checkEqual(r3?.hasHighEntropyToken, true, "JWT segment flagged")

    let r4 = URLSanitizer.sanitize("https://example.com/dl/a1b2c3d4e5f60718293a4b5c")
    checkEqual(r4?.hasHighEntropyToken, true, "hex >= 20 chars flagged")

    checkEqual(URLSanitizer.sanitize("file:///etc/passwd"), nil, "rejects non-http(s) scheme")
    checkEqual(URLSanitizer.sanitize("https://evil\u{202E}.com/"), nil, "rejects BiDi URL")
  }

  private static func testRuleGraphValidator() {
    let idA = UUID()
    let idB = UUID()
    let danglingID = UUID()

    // Cycle A <-> B, self-edge on A, dangling edge on B
    let ruleA = RuleDTO(
      id: idA.uuidString,
      target: "https://WWW.Example.COM/",
      parentRuleIDs: [idA, idB]
    )
    let ruleB = RuleDTO(
      id: idB.uuidString,
      target: "cdn.example.net",
      parentRuleIDs: [idA, danglingID, idA]
    )

    let res = RuleGraphValidator.validate([ruleA, ruleB])
    checkEqual(res.strippedSelfEdges, 1, "stripped self-edge")
    checkEqual(res.strippedDanglingEdges, 1, "stripped dangling edge")
    checkEqual(res.brokenCycles, 1, "broke cycle")
    checkEqual(res.rules[0].target, "example.com", "canonicalized target")

    // Verify no cycles remain (DFS succeeds cleanly on re-validation)
    let revalidated = RuleGraphValidator.validate(res.rules)
    checkEqual(revalidated.brokenCycles, 0, "re-validation finds 0 cycles")
    checkEqual(revalidated.strippedDanglingEdges, 0, "re-validation finds 0 dangling")
    checkEqual(revalidated.strippedSelfEdges, 0, "re-validation finds 0 self-edges")

    // Enforce maxRules = 2048
    let many = (0..<2100).map { RuleDTO(target: "host\($0).example.com") }
    let capped = RuleGraphValidator.validate(many)
    checkEqual(capped.rules.count, AppConstants.maxRules, "capped at AppConstants.maxRules (2048)")
    checkEqual(capped.truncatedCount, 52, "truncatedCount is 52")
  }

  private static func testRuleCompilerAndEffectiveEnabled() {
    let parent1ID = UUID()
    let parent2ID = UUID()
    let sharedChildID = UUID()
    let exclusiveChildID = UUID()
    let pinnedChildID = UUID()

    let parent1 = RuleDTO(id: parent1ID.uuidString, target: "site1.ir", enabled: false)
    let parent2 = RuleDTO(id: parent2ID.uuidString, target: "site2.ir", enabled: true)
    let sharedChild = RuleDTO(
      id: sharedChildID.uuidString,
      target: "shared.ir",
      enabled: true,
      origin: .discoveredAuto,
      independentlyPinned: false,
      parentRuleIDs: [parent1ID, parent2ID]
    )
    let exclusiveChild = RuleDTO(
      id: exclusiveChildID.uuidString,
      target: "only1.ir",
      enabled: true,
      origin: .discoveredAuto,
      independentlyPinned: false,
      parentRuleIDs: [parent1ID]
    )
    let pinnedChild = RuleDTO(
      id: pinnedChildID.uuidString,
      target: "pinned.ir",
      enabled: true,
      origin: .discoveredAuto,
      independentlyPinned: true,
      parentRuleIDs: [parent1ID]
    )

    let all = [parent1, parent2, sharedChild, exclusiveChild, pinnedChild]
    let compiled = RuleCompiler.compile(all)

    check(!compiled.effectivelyEnabledIDs.contains(parent1ID.uuidString), "disabled parent1 not effective")
    check(compiled.effectivelyEnabledIDs.contains(parent2ID.uuidString), "enabled parent2 effective")
    check(compiled.effectivelyEnabledIDs.contains(sharedChildID.uuidString), "shared child stays effective via parent2")
    check(!compiled.effectivelyEnabledIDs.contains(exclusiveChildID.uuidString), "exclusive child disabled when sole parent1 is off")
    check(compiled.effectivelyEnabledIDs.contains(pinnedChildID.uuidString), "independentlyPinned child stays effective")
    checkEqual(compiled.wireRules.count, 3, "compiled wire rules contain only 3 effectively enabled rules")

    // Orphan detection
    let orphans = RuleCompiler.unsharedOrphans(deleting: parent1ID.uuidString, in: all)
    checkEqual(orphans.map(\.id), [exclusiveChildID.uuidString], "only exclusiveChild is an unshared orphan of parent1")

    // Precedence conflict detection: Block shadows Direct
    let blocker = RuleDTO(target: "example.com", action: .block, kind: .domain)
    let directSub = RuleDTO(target: "api.example.com", action: .direct, kind: .domain)
    let conflictCompile = RuleCompiler.compile([blocker, directSub])
    check(conflictCompile.conflicts.contains(where: { $0.kind == .shadowedByBlock && $0.target == "api.example.com" }), "detects shadowedByBlock conflict")
  }

  private static func testWireRuleFrameSizeWorstCase() {
    let label60 = String(repeating: "a", count: 60)
    let maxDomain = "\(label60).\(label60).\(label60).\(String(repeating: "b", count: 55)).com"
    check(maxDomain.utf8.count <= AppConstants.maxTargetBytes, "worst-case domain <= 253 bytes")

    let rules = (0..<AppConstants.maxRules).map { i in
      RuleDTO(
        target: "h\(i).\(maxDomain.dropFirst(4))",
        action: .direct,
        kind: .domain,
        enabled: true,
        dnsMode: .localDHCP,
        sourceURL: "https://example.com/some/very/long/path/that/must/be/stripped/on/wire",
        dismissedDependencies: ["tracker1.com", "tracker2.com"]
      )
    }
    let compiled = RuleCompiler.compile(rules)
    checkEqual(compiled.wireRules.count, AppConstants.maxRules, "all 2048 wire rules compiled")
    check(compiled.estimatedWireBytes < DaemonClient.maxFrameBytes, "worst-case 2048 WireRules (\(compiled.estimatedWireBytes) B) fit under 1 MiB")

    // Ensure WireRule omits dnsMode when .auto
    let autoWire = WireRule(from: RuleDTO(target: "shaparak.ir", dnsMode: .auto))
    let autoJSON = String(decoding: try! JSONEncoder().encode(autoWire), as: UTF8.self)
    check(!autoJSON.contains("dnsMode"), "WireRule omits dnsMode when .auto")

    let localWire = WireRule(from: RuleDTO(target: "shaparak.ir", dnsMode: .localDHCP))
    let localJSON = String(decoding: try! JSONEncoder().encode(localWire), as: UTF8.self)
    check(localJSON.contains("\"dnsMode\":\"localDHCP\""), "WireRule keeps dnsMode when .localDHCP")
  }

  private static func testV5ToV6MigrationAndNewerSchemaRefusal() throws {
    let v5JSON = """
    {
      "schemaVersion": 5,
      "profiles": [
        {
          "name": "Default",
          "rules": [
            { "target": "rtl-theme.com", "action": "direct", "kind": "domain", "enabled": true, "group": "General" }
          ]
        }
      ]
    }
    """.data(using: .utf8)!

    let decoded = try JSONDecoder().decode(AppSettings.self, from: v5JSON)
    checkEqual(decoded.profiles[0].rules[0].origin, .manual, "v5->v6 defaults origin to .manual")
    checkEqual(decoded.profiles[0].rules[0].independentlyPinned, true, "v5->v6 defaults independentlyPinned to true")
    checkEqual(decoded.profiles[0].rules[0].parentRuleIDs, [], "v5->v6 defaults parentRuleIDs to []")
    checkEqual(decoded.profiles[0].rules[0].dismissedDependencies, [], "v5->v6 defaults dismissedDependencies to []")

    let reencoded = try JSONEncoder().encode(decoded)
    let raw = try JSONSerialization.jsonObject(with: reencoded) as? [String: Any]
    checkEqual(raw?["schemaVersion"] as? Int, 6, "v5->v6 writes schemaVersion 6")

    // Atomic backup writer test
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("dr-v6-test-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tmpDir) }
    let backupURL = tmpDir.appendingPathComponent("settings.v5.backup.json")
    try Store.writeFileAtomicallyWithFsync(data: v5JSON, to: backupURL)
    let readBack = try Data(contentsOf: backupURL)
    checkEqual(readBack, v5JSON, "atomic fsync write persists exact v5 backup bytes")

    // Export redaction test
    let ruleWithPrivate = RuleDTO(
      target: "rtl-theme.com",
      sourceURL: "https://rtl-theme.com/private/path/",
      dismissedDependencies: ["yektanet.com"]
    )
    let redacted = ruleWithPrivate.redactedForExport()
    checkEqual(redacted.sourceURL, nil, "redactedForExport clears sourceURL")
    checkEqual(redacted.dismissedDependencies, [], "redactedForExport clears dismissedDependencies")
  }

  private static func testStaticScannerHTMLCSSXXEWAF() {
    let html = """
    <!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://evil.invalid/xxe.dtd">
    <html>
    <head>
      <base href="https://www.rtl-theme.com/">
      <link rel="stylesheet" href="/assets/main.css">
      <link rel="preload" href="https://media.rtlcdn.com/font.woff2">
      <script src="https://cdn.yektanet.com/rg.js"></script>
      <style>
        /* @import "https://commented-out.invalid/a.css"; */
        @import "https://static.rtlcdn.com/theme.css";
        body { background: url('https://img.rtlcdn.com/bg.png'); }
      </style>
    </head>
    <body>
      <a href="https://instagram.com/rtltheme">Instagram</a>
      <a href="https://t.me/rtltheme">Telegram</a>
      <form action="https://form-target.invalid/submit"></form>
      <img src="https://content.rtlcdn.com/hero.webp" srcset="https://thumb.rtlcdn.com/1x.webp 1x, https://thumb.rtlcdn.com/2x.webp 2x">
      <iframe src="https://embed.example.ir/player"></iframe>
    </body>
    </html>
    """

    let res = StaticScanner.parseHTML(
      html: html,
      finalURL: "https://www.rtl-theme.com/category/wp/?secret=123",
      statusCode: 200,
      parentHost: "rtl-theme.com"
    )
    checkEqual(res.finalURL, "https://www.rtl-theme.com/category/wp/", "sanitizes finalURL")
    check(!res.extractedHosts.contains("instagram.com"), "ignores <a href> instagram.com")
    check(!res.extractedHosts.contains("t.me"), "ignores <a href> t.me")
    check(!res.extractedHosts.contains("form-target.invalid"), "ignores <form action>")
    check(!res.extractedHosts.contains("evil.invalid"), "blocks external DTD")
    check(!res.extractedHosts.contains("commented-out.invalid"), "CSS lexer skips comments")
    check(res.extractedHosts.contains("media.rtlcdn.com"), "extracts link[rel=preload]")
    check(res.extractedHosts.contains("cdn.yektanet.com"), "extracts script[src]")
    check(res.extractedHosts.contains("static.rtlcdn.com"), "extracts CSS @import")
    check(res.extractedHosts.contains("img.rtlcdn.com"), "extracts CSS url()")
    check(res.extractedHosts.contains("content.rtlcdn.com"), "extracts img[src]")
    check(res.extractedHosts.contains("thumb.rtlcdn.com"), "extracts img[srcset]")
    check(res.extractedHosts.contains("embed.example.ir"), "extracts iframe[src]")
    checkEqual(res.sameHostStylesheetURLs, ["https://www.rtl-theme.com/assets/main.css"], "records same-host stylesheet URL")

    // WAF detection
    let cf403 = StaticScanner.detectWAF(statusCode: 403, headers: ["cf-ray": "abc123"], body: "Just a moment...")
    check(cf403.suspected, "flags Cloudflare 403 challenge")
    let arvan503 = StaticScanner.detectWAF(statusCode: 503, headers: ["ar-ray": "xyz"], body: "ArvanCloud")
    check(arvan503.suspected, "flags ArvanCloud 503 challenge")
    let ok200 = StaticScanner.detectWAF(statusCode: 200, headers: [:], body: "<html><body>Hello</body></html>")
    check(!ok200.suspected, "clean 200 not flagged as WAF")

    // Linear CSS lexer speed test on ~500 KiB pathological input
    let bigCSS = String(repeating: "a{color:red;background:url(", count: 18_000)
    let start = DispatchTime.now().uptimeNanoseconds
    let extracted = StaticScanner.extractCSSURLs(from: bigCSS)
    let elapsedMs = Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000_000.0
    check(elapsedMs < 200.0, "CSS lexer handles 500 KiB pathological input fast (\(elapsedMs) ms)")
    check(extracted.count <= StaticScanner.maxCSSURLs, "CSS URL count capped")
  }

  private static func testOfflineRuleAuditor() {
    let rParent = RuleDTO(target: "example.com", action: .direct, kind: .domain)
    let rSub = RuleDTO(target: "cdn.example.com", action: .direct, kind: .domain)
    let rRtl = RuleDTO(target: "rtl-theme.com", action: .direct, kind: .domain)
    let rRtlCdn = RuleDTO(target: "rtlcdn.com", action: .direct, kind: .domain)
    let rRisky = RuleDTO(target: "arvanstorage.ir", action: .direct, kind: .domain)
    let rBlock = RuleDTO(target: "blocked.ir", action: .block, kind: .domain)
    let rShadowed = RuleDTO(target: "sub.blocked.ir", action: .direct, kind: .domain)

    let report = OfflineRuleAuditor.audit([rParent, rSub, rRtl, rRtlCdn, rRisky, rBlock, rShadowed])
    check(report.redundantSubdomains.contains(where: { $0.target == "cdn.example.com" }), "detects redundant subdomain")
    check(!report.legacyUnlinkedSiblings.isEmpty, "detects unlinked rtl-theme.com / rtlcdn.com pair")
    check(report.riskySharedInfraOrTrackers.contains(where: { $0.target == "arvanstorage.ir" }), "detects risky shared infra .domain rule")
    check(report.precedenceConflicts.contains(where: { $0.target == "sub.blocked.ir" }), "detects precedence conflict")
  }

  private static func testBatchScannerThreeWayDiff() {
    let parentID = UUID()
    let parent = RuleDTO(id: parentID.uuidString, target: "rtl-theme.com", action: .direct, kind: .domain)
    let existingChild = RuleDTO(
      target: "rtlcdn.com",
      action: .direct,
      kind: .domain,
      origin: .discoveredAuto,
      independentlyPinned: false,
      parentRuleIDs: [parentID]
    )
    let unseenChild = RuleDTO(
      target: "old-helper.rtl-asset.ir",
      action: .direct,
      kind: .domain,
      origin: .discoveredAuto,
      independentlyPinned: false,
      parentRuleIDs: [parentID]
    )

    let diff = BatchScanner.buildDiff(
      for: parent,
      discoveredHosts: ["www.rtl-theme.com", "media.rtlcdn.com", "new-cdn.example.ir"],
      allRules: [parent, existingChild, unseenChild]
    )

    checkEqual(diff.newCandidates.map(\.suggestedTarget), ["example.ir"], "new candidate discovered")
    checkEqual(diff.existingMatched, ["rtlcdn.com"], "existing child matched")
    checkEqual(diff.unseenKept, ["old-helper.rtl-asset.ir"], "unseen child preserved in unseenKept (never auto-deleted)")
  }

  private static func testDaemonContractDecoding() throws {
    let probeJSON = """
    {
      "final_url": "https://www.rtl-theme.com/",
      "resolved_ip": "185.143.233.10",
      "status_code": 200,
      "content_type": "text/html; charset=utf-8",
      "waf_suspected": false,
      "html": "<html></html>",
      "html_truncated": false
    }
    """.data(using: .utf8)!
    let probe = try JSONDecoder().decode(DirectProbeResult.self, from: probeJSON)
    checkEqual(probe.finalURL, "https://www.rtl-theme.com/", "probe final_url")
    checkEqual(probe.resolvedIP, "185.143.233.10", "probe resolved_ip")
    checkEqual(probe.statusCode, 200, "probe status_code")
    checkEqual(probe.wafSuspected, false, "probe waf_suspected")

    let cssJSON = """
    {
      "stylesheets": [
        { "url": "https://www.rtl-theme.com/a.css", "content": "body{}", "truncated": false }
      ]
    }
    """.data(using: .utf8)!
    let css = try JSONDecoder().decode(DirectCSSProbeResult.self, from: cssJSON)
    checkEqual(css.stylesheets.count, 1, "css stylesheets count")
    checkEqual(css.stylesheets[0].truncated, false, "css truncated")

    let startJSON = """
    {
      "session_id": "cap-123",
      "phase": "baseline",
      "expires_at_unix": 1767084000,
      "temp_apex_active": true,
      "temp_apex_domain": "rtl-theme.com"
    }
    """.data(using: .utf8)!
    let started = try JSONDecoder().decode(StartCaptureResult.self, from: startJSON)
    checkEqual(started.sessionID, "cap-123", "start session_id")
    checkEqual(started.tempApexActive, true, "start temp_apex_active")
    checkEqual(started.tempApexDomain, "rtl-theme.com", "start temp_apex_domain")

    let pollJSON = """
    {
      "session_id": "cap-123",
      "phase": "capturing",
      "baseline_remaining_sec": 0,
      "capture_remaining_sec": 42,
      "temp_apex_active": true,
      "temp_apex_revert_reason": null,
      "ech_warning": false,
      "doh_warning": true,
      "dropped_overflow_count": 0,
      "observations": [
        {
          "domain": "media.rtlcdn.com",
          "count": 7,
          "sources": ["dns", "sni"],
          "last_action": "vpn",
          "failure_count": 1,
          "last_failure_kind": "timeout",
          "has_ech": false,
          "doh_suspected": false
        }
      ]
    }
    """.data(using: .utf8)!
    let polled = try JSONDecoder().decode(PollCaptureResult.self, from: pollJSON)
    checkEqual(polled.phase, "capturing", "poll phase")
    checkEqual(polled.captureRemainingSec, 42, "poll capture_remaining_sec")
    checkEqual(polled.dohWarning, true, "poll doh_warning")
    checkEqual(polled.observations.count, 1, "poll observations count")
    checkEqual(polled.observations[0].domain, "media.rtlcdn.com", "obs domain")
    checkEqual(polled.observations[0].count, 7, "obs count")
    checkEqual(polled.observations[0].sources, ["dns", "sni"], "obs sources")
    checkEqual(polled.observations[0].lastAction, "vpn", "obs last_action")
    checkEqual(polled.observations[0].failureCount, 1, "obs failure_count")
    checkEqual(polled.observations[0].lastFailureKind, "timeout", "obs last_failure_kind")
    checkEqual(polled.observations[0].hasECH, false, "obs has_ech")
    checkEqual(polled.observations[0].dohSuspected, false, "obs doh_suspected")

    let stopped = try JSONDecoder().decode(StopCaptureResult.self, from: pollJSON)
    checkEqual(stopped.sessionID, "cap-123", "stop_capture uses PollCaptureResult shape")
  }
}
