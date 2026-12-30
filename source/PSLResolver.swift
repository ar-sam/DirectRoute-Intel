import Foundation

struct PSLMatch: Equatable, Sendable {
  let publicSuffix: String
  let registrableDomain: String?
  let isPrivate: Bool
  let isIranianPrivate: Bool
}

enum PSLResolver {
  /// Multi-label Iranian ICANN suffixes under `.ir`.
  static let iranianICANNSuffixes: Set<String> = [
    "co.ir", "ac.ir", "gov.ir", "org.ir", "net.ir", "sch.ir", "id.ir",
  ]

  /// Iranian multi-tenant cloud, storage, PaaS, and blog hosting private suffixes.
  /// Subdomains under these MUST default to `.exact` rather than collapsing to `eTLD+1`.
  static let iranianPrivateSuffixes: Set<String> = [
    "arvanstorage.ir",
    "arvanstorage.com",
    "s3.ir-thr-at1.arvanstorage.ir",
    "s3.ir-tbz-sh1.arvanstorage.ir",
    "arvancloud.ir",
    "arvancloud.com",
    "arvancdn.ir",
    "liara.space",
    "iran.liara.run",
    "liara.run",
    "parspack.net",
    "parspack.co",
    "abrha.net",
    "chabok.io",
    "hamravesh.app",
    "darkube.app",
    "fandogh.cloud",
    "blogfa.com",
    "mihanblog.com",
    "rozblog.com",
    "parsiblog.com",
  ]

  /// Global ICANN multi-label suffixes (compact curated subset of Mozilla PSL ICANN section).
  static let globalICANNSuffixes: Set<String> = [
    // UK
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk",
    // AU
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au",
    // JP / KR
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "co.kr", "or.kr", "ne.kr", "go.kr",
    // CN / TW / HK
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "com.tw", "org.tw", "com.hk",
    // IN / TR / BR / MX / AR / ZA / NZ / SG / MY / ID / TH / VN / AE / SA / EG / RU / UA
    "co.in", "net.in", "org.in", "gov.in", "ac.in",
    "com.tr", "org.tr", "net.tr", "gov.tr", "edu.tr", "web.tr", "gen.tr",
    "com.br", "org.br", "net.br", "gov.br",
    "com.mx", "org.mx", "net.mx",
    "com.ar", "org.ar",
    "co.za", "org.za",
    "co.nz", "net.nz", "org.nz",
    "com.sg", "org.sg", "com.my", "co.id", "co.th", "com.vn",
    "co.ae", "com.sa", "com.eg", "com.ru", "org.ru", "com.ua",
    // EU / DE / FR / NL / ES / IT / PL / CH / SE / NO / FI / CA
    "eu.org", "co.il", "org.il", "com.pl", "net.pl", "org.pl", "co.at",
    "com.es", "org.es", "com.pt", "co.it",
  ]

  /// Global private multi-tenant suffixes (Mozilla PSL PRIVATE section subset).
  static let globalPrivateSuffixes: Set<String> = [
    "github.io",
    "gitlab.io",
    "pages.dev",
    "workers.dev",
    "r2.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "appspot.com",
    "firebaseapp.com",
    "web.app",
    "cloudfront.net",
    "azureedge.net",
    "azurewebsites.net",
    "fastly.net",
    "s3.amazonaws.com",
    "amazonaws.com",
    "googleapis.com",
    "googleusercontent.com",
    "storage.googleapis.com",
    "myshopify.com",
    "blogspot.com",
    "wordpress.com",
    "medium.com",
    "substack.com",
    "notion.site",
    "glitch.me",
    "replit.app",
    "fly.dev",
    "onrender.com",
    "railway.app",
    "supabase.co",
    "digitaloceanspaces.com",
    "b-cdn.net",
    "cdn77.org",
    "akamaized.net",
    "edgekey.net",
    "edgesuite.net",
    "jsdelivr.net",
    "unpkg.com",
  ]

  /// Wildcard PSL rules (`*.suffix`). Matches any single label directly under `suffix`.
  static let wildcardRules: Set<String> = [
    "s3.amazonaws.com",
    "arvanstorage.ir",
    "arvanstorage.com",
    "ck",
    "fk",
    "kawasaki.jp",
    "nagoya.jp",
  ]

  /// Exception PSL rules (`!host`). Overrides matching wildcard rule.
  static let exceptionRules: Set<String> = [
    "www.ck",
  ]

  /// Resolves the PSL match for a domain or wildcard target.
  static func matchRule(for rawHost: String) -> PSLMatch? {
    let bare = DomainNormalizer.stripWildcard(rawHost)
    guard let host = DomainNormalizer.canonicalizeDomain(bare) else { return nil }
    let labels = host.split(separator: ".").map(String.init)
    guard labels.count >= 2 else { return nil }

    // 1. Check exception rules first (highest precedence in Mozilla PSL spec).
    for i in 0..<labels.count {
      let candidate = labels[i...].joined(separator: ".")
      if exceptionRules.contains(candidate) {
        let suffixLabels = Array(labels[(i + 1)...])
        let suffix = suffixLabels.joined(separator: ".")
        let reg = i >= 0 ? labels[i...].joined(separator: ".") : nil
        return PSLMatch(
          publicSuffix: suffix,
          registrableDomain: reg,
          isPrivate: isPrivateExact(suffix),
          isIranianPrivate: iranianPrivateSuffixes.contains(suffix)
        )
      }
    }

    // 2. Find longest matching rule across exact sets and wildcard rules.
    var bestLabelCount = 1
    var bestSuffix = labels.last!
    var bestPrivate = false
    var bestIranianPrivate = false

    for i in 0..<labels.count {
      let count = labels.count - i
      let candidate = labels[i...].joined(separator: ".")

      if iranianPrivateSuffixes.contains(candidate) {
        if count > bestLabelCount {
          bestLabelCount = count
          bestSuffix = candidate
          bestPrivate = true
          bestIranianPrivate = true
        }
      } else if globalPrivateSuffixes.contains(candidate) {
        if count > bestLabelCount {
          bestLabelCount = count
          bestSuffix = candidate
          bestPrivate = true
          bestIranianPrivate = false
        }
      } else if iranianICANNSuffixes.contains(candidate) || globalICANNSuffixes.contains(candidate) {
        if count > bestLabelCount {
          bestLabelCount = count
          bestSuffix = candidate
          bestPrivate = false
          bestIranianPrivate = false
        }
      }

      // Wildcard rule: if candidate matches wildcardRules and there is a label to its left,
      // the effective public suffix is that left label + candidate.
      if wildcardRules.contains(candidate) && i > 0 {
        let wcCount = count + 1
        if wcCount > bestLabelCount {
          bestLabelCount = wcCount
          bestSuffix = labels[(i - 1)...].joined(separator: ".")
          bestPrivate = isPrivateExact(candidate)
          bestIranianPrivate = iranianPrivateSuffixes.contains(candidate)
        }
      }
    }

    let registrable: String?
    if labels.count > bestLabelCount {
      registrable = labels[(labels.count - bestLabelCount - 1)...].joined(separator: ".")
    } else {
      registrable = nil
    }

    return PSLMatch(
      publicSuffix: bestSuffix,
      registrableDomain: registrable,
      isPrivate: bestPrivate,
      isIranianPrivate: bestIranianPrivate
    )
  }

  static func publicSuffix(of rawHost: String) -> String {
    matchRule(for: rawHost)?.publicSuffix
      ?? DomainNormalizer.stripWildcard(rawHost).split(separator: ".").last.map(String.init)
      ?? ""
  }

  /// Returns `eTLD+1` (registrable domain), or nil if invalid or itself a public suffix.
  static func registrableDomain(of rawHost: String) -> String? {
    matchRule(for: rawHost)?.registrableDomain
  }

  static func isIranianPrivateSuffix(_ rawHost: String) -> Bool {
    let bare = DomainNormalizer.stripWildcard(rawHost)
    return iranianPrivateSuffixes.contains { bare == $0 || bare.hasSuffix("." + $0) }
  }

  static func isPrivateMultiTenantSuffix(_ rawHost: String) -> Bool {
    if isIranianPrivateSuffix(rawHost) { return true }
    let bare = DomainNormalizer.stripWildcard(rawHost)
    return globalPrivateSuffixes.contains { bare == $0 || bare.hasSuffix("." + $0) }
  }

  private static func isPrivateExact(_ suffix: String) -> Bool {
    iranianPrivateSuffixes.contains(suffix) || globalPrivateSuffixes.contains(suffix)
  }
}
