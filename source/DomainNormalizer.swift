import Foundation

enum DomainNormalizer {
  /// Returns true if the string contains any Unicode BiDi control characters
  /// that could be used for visual domain spoofing (RLO/LRO/PDF/LRE/RLE/LRI/RLI/FSI/PDI/LRM/RLM).
  static func containsBiDiControls(_ input: String) -> Bool {
    for scalar in input.unicodeScalars {
      switch scalar.value {
      case 0x200E, 0x200F,        // LRM, RLM
           0x202A...0x202E,       // LRE, RLE, PDF, LRO, RLO
           0x2066...0x2069:       // LRI, RLI, FSI, PDI
        return true
      default:
        continue
      }
    }
    return false
  }

  /// Canonicalizes a domain name to lowercase ASCII/punycode with trailing dots stripped.
  /// Returns nil for empty strings, BiDi control characters, invalid labels, wildcards, or IPs.
  static func canonicalizeDomain(_ raw: String) -> String? {
    guard !containsBiDiControls(raw) else { return nil }
    var s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard !s.isEmpty, s.count <= 512,
      s.rangeOfCharacter(from: .controlCharacters) == nil,
      !s.contains("\\")
    else { return nil }

    while s.hasSuffix(".") {
      s.removeLast()
    }
    guard !s.isEmpty else { return nil }

    // Reject URL components, ports, wildcards, userinfo, and spaces
    guard !s.contains("/"), !s.contains(":"), !s.contains("@"), !s.contains("%"),
      !s.contains("?"), !s.contains("#"), !s.contains("*"), !s.contains(" ")
    else { return nil }

    guard let host = URL(string: "https://" + s)?.host?.lowercased(),
      !host.isEmpty, host.utf8.count <= 253
    else { return nil }

    let labels = host.split(separator: ".", omittingEmptySubsequences: false)
    guard labels.count >= 2,
      labels.allSatisfy({ isValidLabel($0) }),
      !host.utf8.allSatisfy({ (48...57).contains($0) || $0 == 46 })
    else { return nil }

    return host
  }

  /// Canonicalizes a host that may optionally carry a leading `*.` wildcard prefix.
  static func canonicalizeHostOrWildcard(_ raw: String) -> String? {
    guard !containsBiDiControls(raw) else { return nil }
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    if trimmed.hasPrefix("*.") {
      let bare = String(trimmed.dropFirst(2))
      guard let canonical = canonicalizeDomain(bare) else { return nil }
      return "*." + canonical
    }
    return canonicalizeDomain(trimmed)
  }

  /// Strips a leading `*.` wildcard prefix if present and strips trailing dots.
  static func stripWildcard(_ host: String) -> String {
    var s = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    if s.hasPrefix("*.") {
      s = String(s.dropFirst(2))
    }
    while s.hasSuffix(".") {
      s.removeLast()
    }
    return s
  }

  static func isValidLabel(_ label: Substring) -> Bool {
    guard !label.isEmpty, label.utf8.count <= 63,
      label.first != "-", label.last != "-"
    else { return false }
    return label.utf8.allSatisfy {
      (97...122).contains($0) || (48...57).contains($0) || $0 == 45
    }
  }
}
