import Darwin
import Foundation

struct DiscoveryScanResult: Equatable, Sendable {
  let domains: [String]
  let scanOK: Bool
}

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
    readBoundedRegularFileWithStatus(atPath: path, maxBytes: maxBytes).data
  }

  static func readBoundedRegularFileWithStatus(
    atPath path: String,
    maxBytes: Int = maxFileBytes
  ) -> (data: Data?, permissionDenied: Bool) {
    let fd = Darwin.open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
    guard fd >= 0 else {
      let err = errno
      return (nil, err == EACCES || err == EPERM)
    }
    defer { Darwin.close(fd) }

    var st = stat()
    guard fstat(fd, &st) == 0 else { return (nil, false) }
    guard (st.st_mode & S_IFMT) == S_IFREG else { return (nil, false) }
    guard st.st_size > 0 && st.st_size <= off_t(maxBytes) else { return (nil, false) }

    var data = Data()
    data.reserveCapacity(Int(st.st_size))
    var buffer = [UInt8](repeating: 0, count: 8192)
    while true {
      let n = Darwin.read(fd, &buffer, buffer.count)
      if n > 0 {
        if data.count + n > maxBytes {
          return (nil, false)
        }
        data.append(contentsOf: buffer[0..<n])
      } else if n == 0 {
        break
      } else if errno == EINTR {
        continue
      } else {
        let err = errno
        return (nil, err == EACCES || err == EPERM)
      }
    }
    return (data, false)
  }

  /// Unprivileged discovery across known macOS VPN profile locations.
  static func discoverDomains(
    homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
  ) -> [String] {
    discoverDomainsWithStatus(homeDirectory: homeDirectory).domains
  }

  /// Unprivileged discovery returning both validated server domains and whether
  /// all existing profile directories/files were readable (`scanOK`).
  /// Missing directories do NOT clear `scanOK`; permission errors (`EACCES`/`EPERM`) do.
  static func discoverDomainsWithStatus(
    homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
  ) -> DiscoveryScanResult {
    var found = Set<String>()
    var scanOK = true
    let fm = FileManager.default

    // 1. OpenVPN Connect profiles (*.ovpn)
    let ovpnDirs = [
      homeDirectory.appendingPathComponent("Library/Application Support/OpenVPN Connect/profiles"),
      homeDirectory.appendingPathComponent(".config/openvpn"),
    ]
    for dir in ovpnDirs {
      let enumRes = enumerateRegularFilesWithStatus(in: dir, allowedExtensions: ["ovpn", "conf"], fm: fm)
      if !enumRes.scanOK { scanOK = false }
      for file in enumRes.files {
        let readRes = readBoundedRegularFileWithStatus(atPath: file.path)
        if readRes.permissionDenied { scanOK = false }
        guard let data = readRes.data, let text = String(data: data, encoding: .utf8) else { continue }
        for d in extractFromOpenVPN(content: text) {
          found.insert(d)
          if found.count >= maxDiscoveredDomains {
            return DiscoveryScanResult(domains: found.sorted(), scanOK: scanOK)
          }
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
      let enumRes = enumerateRegularFilesWithStatus(in: dir, allowedExtensions: ["conf", "vpn"], fm: fm)
      if !enumRes.scanOK { scanOK = false }
      for file in enumRes.files {
        let readRes = readBoundedRegularFileWithStatus(atPath: file.path)
        if readRes.permissionDenied { scanOK = false }
        guard let data = readRes.data, let text = String(data: data, encoding: .utf8) else { continue }
        for d in extractFromWireGuard(content: text) {
          found.insert(d)
          if found.count >= maxDiscoveredDomains {
            return DiscoveryScanResult(domains: found.sorted(), scanOK: scanOK)
          }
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
      let enumRes = enumerateRegularFilesWithStatus(in: dir, allowedExtensions: ["json", "yaml", "yml"], fm: fm)
      if !enumRes.scanOK { scanOK = false }
      for file in enumRes.files {
        let readRes = readBoundedRegularFileWithStatus(atPath: file.path)
        if readRes.permissionDenied { scanOK = false }
        guard let data = readRes.data, let text = String(data: data, encoding: .utf8) else { continue }
        for d in extractFromGenericConfig(content: text) {
          found.insert(d)
          if found.count >= maxDiscoveredDomains {
            return DiscoveryScanResult(domains: found.sorted(), scanOK: scanOK)
          }
        }
      }
    }

    return DiscoveryScanResult(domains: found.sorted(), scanOK: scanOK)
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

  /// Extracts ONLY transport `server` / `address` / `endpoint` fields from `outbounds`
  /// and `proxies` sections. Never scrapes TLS `serverName`, `sni`, `realitySettings`,
  /// or HTTP `Host` headers (which VLESS+Reality commonly spoofs as apple.com/microsoft.com).
  static func extractFromGenericConfig(content: String) -> [String] {
    let trimmed = content.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.hasPrefix("{") || trimmed.hasPrefix("[") {
      guard let data = trimmed.data(using: .utf8),
        let obj = try? JSONSerialization.jsonObject(with: data)
      else {
        return []
      }
      var result: [String] = []
      var seen = Set<String>()
      extractFromJSONRoot(obj, into: &result, seen: &seen)
      return result
    }
    return extractFromYAMLProxySections(content: content)
  }

  private static func appendCandidate(_ raw: String, into result: inout [String], seen: inout Set<String>) {
    let host = stripEndpointPort(raw)
    if let normalized = normalizeAcceptedDomain(host), seen.insert(normalized).inserted {
      result.append(normalized)
    }
  }

  private static func extractFromJSONRoot(
    _ root: Any,
    into result: inout [String],
    seen: inout Set<String>
  ) {
    if let dict = root as? [String: Any] {
      for sectionKey in ["outbounds", "proxies"] {
        if let items = dict[sectionKey] as? [Any] {
          for item in items {
            if let entry = item as? [String: Any] {
              extractFromJSONOutboundOrProxy(entry, into: &result, seen: &seen)
            }
          }
        }
      }
    } else if let arr = root as? [Any] {
      for item in arr {
        if let dict = item as? [String: Any] {
          extractFromJSONRoot(dict, into: &result, seen: &seen)
        }
      }
    }
  }

  private static func extractFromJSONOutboundOrProxy(
    _ entry: [String: Any],
    into result: inout [String],
    seen: inout Set<String>
  ) {
    // Only transport endpoint keys at outbound/proxy root (never streamSettings/tls/realitySettings/headers).
    for key in ["server", "address", "endpoint"] {
      if let raw = entry[key] as? String {
        appendCandidate(raw, into: &result, seen: &seen)
      }
    }
    guard let settings = entry["settings"] as? [String: Any] else { return }
    for key in ["server", "address", "endpoint"] {
      if let raw = settings[key] as? String {
        appendCandidate(raw, into: &result, seen: &seen)
      }
    }
    for arrayKey in ["vnext", "servers", "peers"] {
      guard let nodes = settings[arrayKey] as? [Any] else { continue }
      for node in nodes {
        guard let nodeDict = node as? [String: Any] else { continue }
        for key in ["address", "server", "endpoint"] {
          if let raw = nodeDict[key] as? String {
            appendCandidate(raw, into: &result, seen: &seen)
          }
        }
      }
    }
  }

  private static let ignoredYAMLSubkeys: Set<String> = [
    "ws-opts",
    "ws-headers",
    "headers",
    "tls",
    "tls-opts",
    "reality-opts",
    "http-opts",
    "h2-opts",
    "grpc-opts",
    "streamsettings",
    "stream-settings",
    "tlssettings",
    "realitysettings",
    "wssettings",
    "httpsettings",
    "grpcsettings",
    "dns",
    "hosts",
  ]

  private static func extractFromYAMLProxySections(content: String) -> [String] {
    var result: [String] = []
    var seen = Set<String>()
    var inTargetSection = false
    var targetSectionIndent = -1
    var ignoredBlockIndent: Int? = nil

    let blockFieldRegex = try? NSRegularExpression(
      pattern: #"(?i)^[- ]*(?:server|address|endpoint)\s*:\s*['"]?([A-Za-z0-9.\-:]+)['"]?\s*(?:#.*)?$"#
    )
    let flowFieldRegex = try? NSRegularExpression(
      pattern: #"(?i)(?:[{,\s])(?:server|address|endpoint)\s*:\s*['"]?([A-Za-z0-9.\-:]+)['"]?(?=[,}\s]|$)"#
    )

    for rawLine in content.split(omittingEmptySubsequences: false, whereSeparator: { $0.isNewline }) {
      let lineStr = String(rawLine)
      let trimmed = lineStr.trimmingCharacters(in: .whitespaces)
      if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }

      let indent = lineStr.prefix(while: { $0 == " " || $0 == "\t" }).count

      // Leaving ignored nested block when indentation returns to or above its header
      if let igIndent = ignoredBlockIndent, indent <= igIndent {
        ignoredBlockIndent = nil
      }

      // Leaving top-level section when indentation returns to or above section header
      if inTargetSection && indent <= targetSectionIndent {
        // List items aligned at the same indent as `proxies:` are still part of the section
        if !(indent == targetSectionIndent && trimmed.hasPrefix("-")) {
          inTargetSection = false
          ignoredBlockIndent = nil
        }
      }

      if !inTargetSection {
        if indent == 0 {
          let lower = trimmed.lowercased()
          if lower == "proxies:" || lower == "outbounds:"
            || lower.hasPrefix("proxies: ") || lower.hasPrefix("outbounds: ")
          {
            inTargetSection = true
            targetSectionIndent = indent
          }
        }
        continue
      }

      if ignoredBlockIndent != nil {
        continue
      }

      // Check whether this line starts an ignored nested mapping (e.g. ws-opts:, headers:, reality-opts:)
      let strippedItem = trimmed.hasPrefix("- ") ? String(trimmed.dropFirst(2)).trimmingCharacters(in: .whitespaces) : trimmed
      if let colonIdx = strippedItem.firstIndex(of: ":") {
        let keyName = strippedItem[..<colonIdx].trimmingCharacters(in: .whitespaces).lowercased()
        if ignoredYAMLSubkeys.contains(keyName) {
          let afterColon = strippedItem[strippedItem.index(after: colonIdx)...].trimmingCharacters(in: .whitespaces)
          if afterColon.isEmpty || afterColon.hasPrefix("#") {
            ignoredBlockIndent = indent
          }
          continue
        }
      }

      if trimmed.contains("{") && trimmed.contains("}") {
        // Strip nested ignored flow maps like `ws-opts: { ... }` before matching transport keys
        let sanitizedFlow = stripIgnoredFlowSubmaps(trimmed)
        let nsRange = NSRange(sanitizedFlow.startIndex..<sanitizedFlow.endIndex, in: sanitizedFlow)
        if let matches = flowFieldRegex?.matches(in: sanitizedFlow, range: nsRange) {
          for match in matches where match.numberOfRanges >= 2 {
            guard let range = Range(match.range(at: 1), in: sanitizedFlow) else { continue }
            appendCandidate(String(sanitizedFlow[range]), into: &result, seen: &seen)
          }
        }
      } else {
        let nsRange = NSRange(trimmed.startIndex..<trimmed.endIndex, in: trimmed)
        if let match = blockFieldRegex?.firstMatch(in: trimmed, range: nsRange),
          match.numberOfRanges >= 2,
          let range = Range(match.range(at: 1), in: trimmed)
        {
          appendCandidate(String(trimmed[range]), into: &result, seen: &seen)
        }
      }
    }
    return result
  }

  private static func stripIgnoredFlowSubmaps(_ line: String) -> String {
    var out = line
    for key in ignoredYAMLSubkeys {
      guard let regex = try? NSRegularExpression(
        pattern: "(?i)" + NSRegularExpression.escapedPattern(for: key) + #"\s*:\s*\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}"#
      ) else { continue }
      let range = NSRange(out.startIndex..<out.endIndex, in: out)
      out = regex.stringByReplacingMatches(in: out, range: range, withTemplate: "")
    }
    return out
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

  private static func enumerateRegularFilesWithStatus(
    in directory: URL,
    allowedExtensions: Set<String>,
    fm: FileManager
  ) -> (files: [URL], scanOK: Bool) {
    var isDir: ObjCBool = false
    guard fm.fileExists(atPath: directory.path, isDirectory: &isDir) else {
      // Missing directory is normal; only unreadable existing directories fail scanOK.
      return ([], true)
    }
    guard isDir.boolValue else {
      return ([], true)
    }
    do {
      let entries = try fm.contentsOfDirectory(
        at: directory,
        includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey],
        options: [.skipsHiddenFiles]
      )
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
      return (files, true)
    } catch {
      let nsErr = error as NSError
      let isPermDenied =
        (nsErr.domain == NSCocoaErrorDomain && nsErr.code == NSFileReadNoPermissionError)
        || (nsErr.domain == NSPOSIXErrorDomain && (nsErr.code == Int(EACCES) || nsErr.code == Int(EPERM)))
        || ((nsErr.userInfo[NSUnderlyingErrorKey] as? NSError).map {
          $0.domain == NSPOSIXErrorDomain && ($0.code == Int(EACCES) || $0.code == Int(EPERM))
        } ?? false)
      return ([], !isPermDenied)
    }
  }
}
