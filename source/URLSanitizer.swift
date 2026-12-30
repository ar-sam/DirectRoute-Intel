import Darwin
import Foundation

struct SanitizedURLResult: Equatable, Sendable {
  let sanitized: String
  let hasHighEntropyToken: Bool
  let warnings: [String]
}

enum URLSanitizer {
  /// Returns true if the host is disallowed for outbound SSRF-safe scanning:
  /// raw IP literals (IPv4/IPv6/numeric-obfuscated), `localhost`, `*.localhost`,
  /// `*.local`, single-label hosts, empty hosts, or hosts with BiDi controls.
  static func isDisallowedScanHost(_ rawHost: String) -> Bool {
    let trimmed = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard !trimmed.isEmpty, !DomainNormalizer.containsBiDiControls(trimmed) else {
      return true
    }

    var bare = trimmed
    if bare.hasPrefix("[") && bare.hasSuffix("]") {
      bare = String(bare.dropFirst().dropLast())
    }
    while bare.hasSuffix(".") {
      bare.removeLast()
    }
    guard !bare.isEmpty else { return true }

    if bare == "localhost" || bare.hasSuffix(".localhost") || bare.hasSuffix(".local") {
      return true
    }

    // Raw IPv6 (or any colon-bearing host literal)
    var v6 = in6_addr()
    if bare.contains(":") || inet_pton(AF_INET6, bare, &v6) == 1 {
      return true
    }

    // Raw IPv4 literal
    var v4 = in_addr()
    if inet_pton(AF_INET, bare, &v4) == 1 {
      return true
    }

    // Numeric/octal/short-form IPv4 literals (e.g. "127.1", "0177.0.0.1", "2130706433")
    if bare.utf8.allSatisfy({ (48...57).contains($0) || $0 == 46 }) {
      return true
    }

    // Hex-only single-label or obfuscated integer literals (e.g. "0x7f000001")
    let labels = bare.split(separator: ".", omittingEmptySubsequences: false)
    if labels.count < 2 || labels.contains(where: { $0.isEmpty }) {
      return true
    }

    return false
  }

  /// Returns true if `rawURL` is a valid http/https URL whose host passes `isDisallowedScanHost`.
  static func isSafePublicURL(_ rawURL: String) -> Bool {
    let trimmed = rawURL.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, !DomainNormalizer.containsBiDiControls(trimmed),
      let components = URLComponents(string: trimmed),
      let scheme = components.scheme?.lowercased(),
      scheme == "http" || scheme == "https",
      let host = components.host
    else { return false }
    return !isDisallowedScanHost(host)
  }

  /// Sanitizes a URL to `scheme://host/path`, stripping query, fragment, and userinfo.
  /// Flags high-entropy path segments (JWT, UUID, hex >= 20 chars, long mixed tokens).
  static func sanitize(_ raw: String) -> SanitizedURLResult? {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, !DomainNormalizer.containsBiDiControls(trimmed) else {
      return nil
    }
    guard var components = URLComponents(string: trimmed),
      let scheme = components.scheme?.lowercased(),
      scheme == "http" || scheme == "https",
      let rawHost = components.host?.lowercased(),
      !rawHost.isEmpty
    else {
      return nil
    }

    let hadQueryOrFragment = (components.query != nil) || (components.fragment != nil)
    let hadUserinfo = (components.user != nil) || (components.password != nil)

    components.scheme = scheme
    components.host = rawHost
    components.user = nil
    components.password = nil
    components.query = nil
    components.fragment = nil

    // Normalize empty path to "/" for consistency
    let path = components.path.isEmpty ? "/" : components.path
    components.path = path

    guard let out = components.string else { return nil }

    var warnings: [String] = []
    if hadUserinfo {
      warnings.append("stripped_userinfo")
    }
    if hadQueryOrFragment {
      warnings.append("stripped_query_or_fragment")
    }

    let highEntropy = containsHighEntropySegment(inPath: path)
    if highEntropy {
      warnings.append("high_entropy_path_token")
    }

    return SanitizedURLResult(
      sanitized: out,
      hasHighEntropyToken: highEntropy,
      warnings: warnings
    )
  }

  /// Checks each path segment for JWT, UUID, hex >= 20 chars, or long mixed-entropy tokens.
  static func containsHighEntropySegment(inPath path: String) -> Bool {
    let segments = path.split(separator: "/").map(String.init)
    for seg in segments {
      if seg.isEmpty { continue }
      if isJWT(seg) || isUUID(seg) || isLongHex(seg) || isLongMixedToken(seg) {
        return true
      }
    }
    return false
  }

  private static func isJWT(_ seg: String) -> Bool {
    let parts = seg.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 3 else { return false }
    guard parts[0].hasPrefix("eyJ"), parts[0].count >= 8, parts[1].count >= 8, parts[2].count >= 8
    else { return false }
    return parts.allSatisfy { part in
      part.utf8.allSatisfy { b in
        (65...90).contains(b) || (97...122).contains(b) || (48...57).contains(b)
          || b == 45 || b == 95
      }
    }
  }

  private static func isUUID(_ seg: String) -> Bool {
    UUID(uuidString: seg) != nil
  }

  private static func isLongHex(_ seg: String) -> Bool {
    guard seg.count >= 20 else { return false }
    return seg.utf8.allSatisfy { b in
      (48...57).contains(b) || (65...70).contains(b) || (97...102).contains(b)
    }
  }

  private static func isLongMixedToken(_ seg: String) -> Bool {
    guard seg.count >= 28 else { return false }
    var hasUpper = false
    var hasLower = false
    var hasDigit = false
    for b in seg.utf8 {
      if (65...90).contains(b) {
        hasUpper = true
      } else if (97...122).contains(b) {
        hasLower = true
      } else if (48...57).contains(b) {
        hasDigit = true
      } else if b == 45 || b == 95 {
        continue
      } else {
        return false
      }
    }
    return (hasUpper && hasLower && hasDigit)
  }
}
