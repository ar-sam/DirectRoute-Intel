import Foundation

enum DomainRiskTier: String, Codable, CaseIterable, Sendable {
  case dedicatedSisterAsset
  case sharedMultiTenantInfra
  case paymentGateway
  case thirdPartyStandard
  case excludedKeepOnVPN
}

struct DomainClassification: Equatable, Sendable {
  let host: String
  let tier: DomainRiskTier
  let suggestedTarget: String
  let suggestedKind: RuleKind
  let preselected: Bool
  let lockExact: Bool
  let reasonKey: String
}

enum DomainClassifier {
  /// Dedicated sister-asset domain mappings (parent registrable domain -> sister registrable domains).
  /// Fixes the legacy SharedCDNAdvisor conflation where `rtlcdn.com` was mislabeled as shared CDN.
  static let dedicatedSisterMap: [String: Set<String>] = [
    "rtl-theme.com": ["rtlcdn.com"],
    "rtlcdn.com": ["rtl-theme.com"],
    "divar.ir": ["divarcdn.com"],
    "divarcdn.com": ["divar.ir"],
    "snapp.ir": ["snapp.site", "snapp.cab"],
    "snappfood.ir": ["snappfood.com"],
    "aparat.com": ["sabaidea.com"],
    "filimo.com": ["filimo.school"],
    "torob.com": ["torob.ir"],
    "basalam.com": ["basalam.ir"],
    "cafebazaar.ir": ["cafebazaar.org", "bazaar.ir"],
    "digikala.com": ["digikala.ir"],
  ]

  /// Social networks, messaging apps, and global trackers that should stay on VPN by default.
  static let excludedKeepOnVPNDomains: Set<String> = [
    // Messaging / Social
    "t.me", "telegram.org", "telegram.me", "tdesktop.com",
    "instagram.com", "cdninstagram.com",
    "fb.com", "facebook.com", "fbcdn.net", "messenger.com",
    "twitter.com", "x.com", "twimg.com", "t.co",
    "linkedin.com", "licdn.com",
    "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com",
    "tiktok.com", "reddit.com", "redd.it",
    "discord.com", "discord.gg", "discordapp.com",
    "whatsapp.com", "whatsapp.net",
    "signal.org",
    // Global analytics / trackers / ads
    "googletagmanager.com",
    "google-analytics.com",
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "connect.facebook.net",
    "facebook.net",
    "sentry.io",
    "mixpanel.com",
    "hotjar.com",
    "amplitude.com",
    "segment.io",
    "clarity.ms",
    "analytics.google.com",
  ]

  /// Shared multi-tenant CDNs, cloud storage, PaaS, and ad-tech/push networks.
  /// Routing their apex directly can affect unrelated websites.
  static let sharedMultiTenantInfraDomains: Set<String> = [
    // Iranian cloud / storage / ad-tech / push
    "arvanstorage.ir", "arvanstorage.com", "arvancloud.ir", "arvancloud.com", "arvancdn.ir",
    "liara.space", "liara.run", "parspack.net", "parspack.co", "abrha.net",
    "yektanet.com", "mediaad.org", "najva.com", "tapsell.ir", "sabavision.com",
    "sanjagh.com", "pushe.co", "chabok.io",
    // Global multi-tenant CDNs & PaaS
    "cloudfront.net", "cloudflare.com", "cloudflare-dns.com", "cloudflare.net",
    "fastly.net", "akamai.net", "akamaized.net", "edgekey.net", "edgesuite.net",
    "azureedge.net", "azurewebsites.net", "workers.dev", "pages.dev", "r2.dev",
    "vercel.app", "netlify.app", "herokuapp.com", "appspot.com",
    "github.io", "gitlab.io", "githubusercontent.com",
    "googleapis.com", "googleusercontent.com", "gstatic.com",
    "unpkg.com", "jsdelivr.net", "cdnjs.cloudflare.com", "b-cdn.net", "cdn77.org",
    "s3.amazonaws.com", "digitaloceanspaces.com",
  ]

  /// Known Iranian payment gateways and banking portals.
  static let paymentGatewayDomains: Set<String> = [
    "shaparak.ir", "zarinpal.com", "idpay.ir", "payping.ir", "zibal.ir",
    "vandar.io", "nextpay.org", "sep.ir", "pep.co.ir", "behpardakht.com",
    "asanpardakht.ir", "sadadpsp.ir", "pec.ir", "fanava.ir", "iran-kish.ir",
    "sepehrpay.com", "pay.ir", "bitpay.ir", "snapppay.ir", "digipay.ir",
  ]

  /// Legacy token heuristic used only by the backward-compatible `SharedCDNAdvisor` facade.
  private static let legacySharedCDNDomains: Set<String> = [
    "digikala.com", "snapp.ir", "snappfood.ir", "divar.ir", "torob.com",
    "aparat.com", "filimo.com", "namava.ir", "zarinpal.com", "blubank.com", "tapsi.ir",
  ]
  private static let legacyCDNTokens: [String] = [
    "cdn", "cloudflare", "arvan", "fastly", "akamai", "cloudfront",
    "workers.dev", "pages.dev", "edge", "static", "assets",
  ]

  /// Classifies a discovered domain relative to an optional parent host.
  static func classify(_ rawHost: String, parentHost: String? = nil) -> DomainClassification {
    let bare = DomainNormalizer.stripWildcard(rawHost)
    let host = DomainNormalizer.canonicalizeDomain(bare) ?? bare
    let pslMatch = PSLResolver.matchRule(for: host)
    let regDomain = pslMatch?.registrableDomain ?? host

    // 1. Excluded (keep on VPN) — highest safety priority
    if matchesAny(host: host, set: excludedKeepOnVPNDomains) {
      return DomainClassification(
        host: host,
        tier: .excludedKeepOnVPN,
        suggestedTarget: host,
        suggestedKind: .exact,
        preselected: false,
        lockExact: true,
        reasonKey: "excluded_keep_on_vpn"
      )
    }

    // 2. Payment gateways
    if matchesAny(host: host, set: paymentGatewayDomains) {
      return DomainClassification(
        host: host,
        tier: .paymentGateway,
        suggestedTarget: regDomain,
        suggestedKind: .domain,
        preselected: false,
        lockExact: false,
        reasonKey: "payment_gateway"
      )
    }

    // 3. Dedicated sister asset for the parent host (checked BEFORE shared CDN heuristics
    //    so e.g. `dl.rtlcdn.com` for `rtl-theme.com` is NOT flagged as shared multi-tenant infra)
    if let parentHost, isDedicatedSister(host: host, of: parentHost) {
      return DomainClassification(
        host: host,
        tier: .dedicatedSisterAsset,
        suggestedTarget: regDomain,
        suggestedKind: .domain,
        preselected: true,
        lockExact: false,
        reasonKey: "dedicated_sister_asset"
      )
    }

    // 4. Shared multi-tenant infra (PSL private suffixes or known shared infra/ad-tech)
    if pslMatch?.isPrivate == true
      || PSLResolver.isPrivateMultiTenantSuffix(host)
      || matchesAny(host: host, set: sharedMultiTenantInfraDomains)
    {
      return DomainClassification(
        host: host,
        tier: .sharedMultiTenantInfra,
        suggestedTarget: host,
        suggestedKind: .exact,
        preselected: false,
        lockExact: true,
        reasonKey: "shared_multi_tenant_infra"
      )
    }

    // 5. Same registrable domain as parent (if caller passed a sibling subdomain)
    if let parentHost, isSameOrSubdomain(host: host, of: parentHost) {
      let parentReg = PSLResolver.registrableDomain(of: parentHost) ?? DomainNormalizer.stripWildcard(parentHost)
      return DomainClassification(
        host: host,
        tier: .dedicatedSisterAsset,
        suggestedTarget: parentReg,
        suggestedKind: .domain,
        preselected: true,
        lockExact: false,
        reasonKey: "same_registrable_domain"
      )
    }

    // 6. Default third-party standard dependency
    return DomainClassification(
      host: host,
      tier: .thirdPartyStandard,
      suggestedTarget: regDomain,
      suggestedKind: .domain,
      preselected: false,
      lockExact: false,
      reasonKey: "third_party_standard"
    )
  }

  /// Returns true if `host` belongs to a known dedicated sister domain of `parentHost`.
  static func isDedicatedSister(host rawHost: String, of rawParent: String) -> Bool {
    let hostBare = DomainNormalizer.stripWildcard(rawHost)
    let parentBare = DomainNormalizer.stripWildcard(rawParent)
    guard let hostReg = PSLResolver.registrableDomain(of: hostBare),
      let parentReg = PSLResolver.registrableDomain(of: parentBare)
    else { return false }
    if hostReg == parentReg { return false }
    if let sisters = dedicatedSisterMap[parentReg], sisters.contains(hostReg) {
      return true
    }
    return false
  }

  /// Returns true if `host` equals `parentHost` or is a subdomain of `parentHost`.
  static func isSameOrSubdomain(host rawHost: String, of rawParent: String) -> Bool {
    let hostBare = DomainNormalizer.stripWildcard(rawHost)
    let parentBare = DomainNormalizer.stripWildcard(rawParent)
    return hostBare == parentBare || hostBare.hasSuffix("." + parentBare)
  }

  /// Returns true if `host` is covered by an existing rule's registrable domain / exact match.
  static func isCoveredBy(host rawHost: String, rules: [RuleDTO], action: RuleAction? = nil) -> Bool {
    let bare = DomainNormalizer.stripWildcard(rawHost)
    for r in rules where r.enabled {
      if let action, r.action != action { continue }
      switch r.kind {
      case .exact:
        if r.target == bare { return true }
      case .domain:
        if bare == r.target || bare.hasSuffix("." + r.target) { return true }
      case .wildcard:
        let wb = DomainNormalizer.stripWildcard(r.target)
        if bare.hasSuffix("." + wb) { return true }
      case .ip, .cidr:
        continue
      }
    }
    return false
  }

  /// Backward-compatible check used by `SharedCDNAdvisor`.
  /// Intentionally excludes `rtlcdn.com` and `rtl-theme.com` from shared multi-tenant CDN flagging.
  static func isSharedCDNCandidate(_ rule: RuleDTO) -> Bool {
    guard rule.kind == .domain || rule.kind == .exact || rule.kind == .wildcard else {
      return false
    }
    let bare = DomainNormalizer.stripWildcard(rule.target)
    if bare == "rtlcdn.com" || bare.hasSuffix(".rtlcdn.com")
      || bare == "rtl-theme.com" || bare.hasSuffix(".rtl-theme.com")
    {
      return false
    }
    if PSLResolver.isPrivateMultiTenantSuffix(bare)
      || matchesAny(host: bare, set: sharedMultiTenantInfraDomains)
    {
      return true
    }
    if legacyCDNTokens.contains(where: { bare.contains($0) }) { return true }
    return legacySharedCDNDomains.contains { bare == $0 || bare.hasSuffix("." + $0) }
  }

  private static func matchesAny(host: String, set: Set<String>) -> Bool {
    if set.contains(host) { return true }
    var idx = host.firstIndex(of: ".")
    while let dot = idx {
      let suffix = String(host[host.index(after: dot)...])
      if set.contains(suffix) { return true }
      idx = host[host.index(after: dot)...].firstIndex(of: ".")
    }
    return false
  }
}
