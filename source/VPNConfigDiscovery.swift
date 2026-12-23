import Darwin
import Foundation

enum VPNConfigDiscovery {
  static let maxFileBytes: Int = 256 * 1024  // 256 KB hard cap
  static let maxDiscoveredDomains: Int = 128

  /// Multi-tenant CDN and shared infrastructure domains that must never be
  /// auto-exempted as VPN server endpoints (prevents strictKillSwitch bypass).
  static let cdnDenylist: Set<String> = [
    "cloudflare.com",
    "googleapis.com",
    "google.com",
    "gstatic.com",
    "amazonaws.com",
    "github.com",
    "cloudfront.net",
    "fastly.net",
    "akamai.net",
    "akamaiedge.net",
    "azureedge.net",
    "workers.dev",
    "pages.dev",
  ]

  static func isDeniedCDN(_ host: String) -> Bool {
    let lower = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard !lower.isEmpty else { return true }
    return cdnDenylist.contains { denied in
      lower == denied || lower.hasSuffix("." + denied)
    }
  }

  /// Strict FQDN validation: ASCII DNS labels only, 2+ labels, alpha TLD >= 2 chars,
  /// no IP literals, no localhost, no wildcards/paths/ports.
  static func isValidVPNEndpointDomain(_ raw: String) -> Bool {
    var s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    if s.hasSuffix(".") { s.removeLast() }
    guard !s.isEmpty, s.utf8.count <= 253 else { return false }
    if s == "localhost" || s.hasSuffix(".local") || s.hasSuffix(".localhost") {
      return false
    }

    // Reject IPv4/IPv6 literals
    var v4 = in_addr()
    var v6 = in6_addr()
    if inet_pton(AF_INET, s, &v4) == 1 || inet_pton(AF_INET6, s, &v6) == 1 {
      return false
    }

    let labels = s.split(separator: ".", omittingEmptySubsequences: false)
    guard labels.count >= 2 else { return false }
    for label in labels {
      guard !label.isEmpty, label.utf8.count <= 63 else { return false }
      guard let first = label.utf8.first, let last = label.utf8.last else { return false }
      let isFirstAlnum = (97...122).contains(first) || (48...57).contains(first)
      let isLastAlnum = (97...122).contains(last) || (48...57).contains(last)
      guard isFirstAlnum && isLastAlnum else { return false }
      for byte in label.utf8 {
        guard (97...122).contains(byte) || (48...57).contains(byte) || byte == 45 else {
          return false
        }
      }
    }

    // TLD must be alphabetic and at least 2 characters
    guard let tld = labels.last, tld.utf8.count >= 2,
      tld.utf8.allSatisfy({ (97...122).contains($0) })
    else { return false }

    return true
  }

  static func normalizeAcceptedDomain(_ raw: String) -> String? {
    var s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    if s.hasSuffix(".") { s.removeLast() }
    guard isValidVPNEndpointDomain(s), !isDeniedCDN(s) else { return nil }
    return s
  }

  /// Reads a regular file safely using O_NOFOLLOW and rejects symlinks, non-regular
  /// files, and files larger than `maxBytes`.
  static func readBoundedRegularFile(atPath path: String, maxBytes: Int = maxFileBytes) -> Data? {
    let fd = Darwin.open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
    guard fd >= 0 else { return nil }
    defer { Darwin.close(fd) }

    var st = stat()
    guard fstat(fd, &st) == 0 else { return nil }
    guard (st.st_mode & S_IFMT) == S_IFREG else { return nil }
    guard st.st_size > 0 && st.st_size <= off_t(maxBytes) else { return nil }

    var data = Data()
    data.reserveCapacity(Int(st.st_size))
    var buffer = [UInt8](repeating: 0, count: 8192)
    while true {
      let n = Darwin.read(fd, &buffer, buffer.count)
      if n > 0 {
        if data.count + n > maxBytes {
          return nil
        }
        data.append(contentsOf: buffer[0..<n])
      } else if n == 0 {
        break
      } else if errno == EINTR {
        continue
      } else {
        return nil
      }
    }
    return data
  }

  /// Unprivileged discovery across known macOS VPN profile locations.
  static func discoverDomains(homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser) -> [String] {
    var found = Set<String>()
    let fm = FileManager.default

    // 1. OpenVPN Connect profiles (*.ovpn)
    let ovpnDirs = [
      homeDirectory.appendingPathComponent("Library/Application Support/OpenVPN Connect/profiles"),
      homeDirectory.appendingPathComponent(".config/openvpn"),
    ]
    for dir in ovpnDirs {
      for file in enumerateRegularFiles(in: dir, allowedExtensions: ["ovpn", "conf"], fm: fm) {
        guard let data = readBoundedRegularFile(atPath: file.path),
          let text = String(data: data, encoding: .utf8)
        else { continue }
        for d in extractFromOpenVPN(content: text) {
          found.insert(d)
          if found.count >= maxDiscoveredDomains { return found.sorted() }
        }
      }
    }

    // 2. WireGuard / AmneziaWG readable configs
    let wgDirs = [
      homeDirectory.appendingPathComponent("Library/Application Support/AmneziaVPN"),
      homeDirectory.appendingPathComponent("Library/Application Support/WireGuard"),
      homeDirectory.appendingPathComponent(".config/wireguard"),
    ]
    for dir in wgDirs {
      for file in enumerateRegularFiles(in: dir, allowedExtensions: ["conf", "vpn"], fm: fm) {
        guard let data = readBoundedRegularFile(atPath: file.path),
          let text = String(data: data, encoding: .utf8)
        else { continue }
        for d in extractFromWireGuard(content: text) {
          found.insert(d)
          if found.count >= maxDiscoveredDomains { return found.sorted() }
        }
      }
    }

    // 3. Happ / Clash / sing-box / xray readable configs
    let proxyDirs = [
      homeDirectory.appendingPathComponent("Library/Application Support/Happ"),
      homeDirectory.appendingPathComponent("Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"),
      homeDirectory.appendingPathComponent(".config/clash"),
      homeDirectory.appendingPathComponent(".config/sing-box"),
      homeDirectory.appendingPathComponent(".config/xray"),
    ]
    for dir in proxyDirs {
      for file in enumerateRegularFiles(in: dir, allowedExtensions: ["json", "yaml", "yml"], fm: fm) {
        guard let data = readBoundedRegularFile(atPath: file.path),
          let text = String(data: data, encoding: .utf8)
        else { continue }
        for d in extractFromGenericConfig(content: text) {
          found.insert(d)
          if found.count >= maxDiscoveredDomains { return found.sorted() }
        }
      }
    }

    return found.sorted()
  }

  static func extractFromOpenVPN(content: String) -> [String] {
    var result: [String] = []
    var seen = Set<String>()
    for rawLine in content.split(whereSeparator: { $0.isNewline }) {
      let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
      guard !line.isEmpty, !line.hasPrefix("#"), !line.hasPrefix(";") else { continue }
      let parts = line.split(whereSeparator: { $0.isWhitespace })
      guard parts.count >= 2, parts[0].lowercased() == "remote" else { continue }
      let candidate = String(parts[1])
      if let normalized = normalizeAcceptedDomain(candidate), seen.insert(normalized).inserted {
        result.append(normalized)
      }
    }
    return result
  }

  static func extractFromWireGuard(content: String) -> [String] {
    var result: [String] = []
    var seen = Set<String>()
    for rawLine in content.split(whereSeparator: { $0.isNewline }) {
      let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
      guard !line.isEmpty, !line.hasPrefix("#"), !line.hasPrefix(";") else { continue }
      guard let eqIdx = line.firstIndex(of: "=") else { continue }
      let key = line[..<eqIdx].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
      guard key == "endpoint" else { continue }
      let value = line[line.index(after: eqIdx)...].trimmingCharacters(in: .whitespacesAndNewlines)
      let host = stripEndpointPort(value)
      if let normalized = normalizeAcceptedDomain(host), seen.insert(normalized).inserted {
        result.append(normalized)
      }
    }
    return result
  }

  static func extractFromGenericConfig(content: String) -> [String] {
    var result: [String] = []
    var seen = Set<String>()
    // Matches JSON `"server": "host"` / `"address": "host"` and YAML `server: host`
    let patterns = [
      #"(?i)"(?:server|address)"\s*:\s*"([^"\s]+)""#,
      #"(?im)^\s*-?\s*(?:server|address)\s*:\s*['"]?([A-Za-z0-9.\-]+)['"]?\s*$"#,
    ]
    let nsRange = NSRange(content.startIndex..<content.endIndex, in: content)
    for pattern in patterns {
      guard let regex = try? NSRegularExpression(pattern: pattern) else { continue }
      for match in regex.matches(in: content, range: nsRange) {
        guard match.numberOfRanges >= 2,
          let range = Range(match.range(at: 1), in: content)
        else { continue }
        let candidate = stripEndpointPort(String(content[range]))
        if let normalized = normalizeAcceptedDomain(candidate), seen.insert(normalized).inserted {
          result.append(normalized)
        }
      }
    }
    return result
  }

  private static func stripEndpointPort(_ raw: String) -> String {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.hasPrefix("[") {
      return ""  // Bracketed IPv6 literal, not an FQDN
    }
    if let colonIdx = trimmed.lastIndex(of: ":") {
      let portPart = trimmed[trimmed.index(after: colonIdx)...]
      if !portPart.isEmpty && portPart.allSatisfy({ $0 >= "0" && $0 <= "9" }) {
        return String(trimmed[..<colonIdx])
      }
    }
    return trimmed
  }

  private static func enumerateRegularFiles(
    in directory: URL,
    allowedExtensions: Set<String>,
    fm: FileManager
  ) -> [URL] {
    var isDir: ObjCBool = false
    guard fm.fileExists(atPath: directory.path, isDirectory: &isDir), isDir.boolValue else {
      return []
    }
    guard let entries = try? fm.contentsOfDirectory(
      at: directory,
      includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey],
      options: [.skipsHiddenFiles]
    ) else {
      return []
    }
    var files: [URL] = []
    for url in entries {
      let ext = url.pathExtension.lowercased()
      guard allowedExtensions.contains(ext) else { continue }
      let vals = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
      if vals?.isSymbolicLink == true { continue }
      if vals?.isRegularFile == true {
        files.append(url)
      }
    }
    return files
  }
}
