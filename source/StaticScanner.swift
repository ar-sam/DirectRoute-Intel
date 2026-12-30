import Foundation
import libxml2

struct WAFCheckResult: Equatable, Sendable {
  let suspected: Bool
  let reason: String?
}

struct StaticScanResult: Equatable, Sendable {
  let finalURL: String
  let statusCode: Int
  let contentType: String?
  let wafSuspected: Bool
  let wafReason: String?
  let htmlTruncated: Bool
  let extractedHosts: [String]
  let sameHostStylesheetURLs: [String]
  let classifications: [DomainClassification]
}

enum StaticScannerError: Error, Equatable, Sendable {
  case invalidURL
  case unsupportedScheme
  case disallowedHost(String)
  case tooManyRedirects
  case crossHostRedirect
  case httpsDowngrade
  case networkFailure(String)
  case invalidResponse
}

enum StaticScanner {
  static let maxBodyBytes = 512 * 1024  // 512 KiB
  static let maxRedirects = 3
  static let requestTimeout: TimeInterval = 10.0
  static let maxCSSURLs = 1000
  static let maxSameHostStylesheets = 5

  private static let relevantLinkRels: Set<String> = [
    "stylesheet", "preload", "prefetch", "modulepreload",
    "preconnect", "dns-prefetch", "icon", "shortcut", "apple-touch-icon",
  ]

  /// Concrete challenge signatures that indicate WAF even on HTTP 200.
  private static let wafStrongBodySignatures: [(token: String, label: String)] = [
    ("checking your browser", "Cloudflare browser check"),
    ("just a moment...", "Cloudflare challenge"),
    ("just a moment", "Cloudflare challenge"),
    ("attention required! | cloudflare", "Cloudflare block"),
    ("attention required", "Cloudflare block"),
    ("/cdn-cgi/challenge-platform/", "Cloudflare challenge platform"),
    ("cf-chl-", "Cloudflare JS challenge"),
    ("ar-captcha", "ArvanCloud captcha"),
    ("در حال بررسی مرورگر", "ArvanCloud browser check"),
  ]

  /// Brand tokens that commonly appear in healthy page footers (e.g. "Powered by ArvanCloud").
  /// Only treated as WAF when paired with HTTP >= 400 or a concrete challenge phrase.
  private static let wafBrandBodySignatures: [(token: String, label: String)] = [
    ("arvancloud", "ArvanCloud WAF"),
    ("اروان کلود", "ArvanCloud WAF"),
  ]

  private static let wafChallengePhrases: [String] = [
    "captcha", "challenge", "verify you are human", "browser check",
    "access denied", "rate limit", "too many requests", "ddos protection",
    "کپچا", "چالش", "بررسی مرورگر", "تایید هویت", "دسترسی محدود",
  ]

  /// Scans a URL over the active route using an ephemeral URLSession (no cookies/cache).
  /// Never performs a direct probe. Rejects raw IPs, localhost, .local, and single-label hosts.
  static func scanActiveRoute(url rawURL: String, parentHost: String? = nil) async throws -> StaticScanResult {
    guard let startURL = URL(string: rawURL.trimmingCharacters(in: .whitespacesAndNewlines)),
      let scheme = startURL.scheme?.lowercased(),
      scheme == "http" || scheme == "https",
      let startHost = startURL.host?.lowercased(),
      !startHost.isEmpty
    else {
      throw StaticScannerError.invalidURL
    }
    guard !URLSanitizer.isDisallowedScanHost(startHost) else {
      throw StaticScannerError.disallowedHost(startHost)
    }

    let config = URLSessionConfiguration.ephemeral
    config.httpCookieAcceptPolicy = .never
    config.httpShouldSetCookies = false
    config.urlCache = nil
    config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
    config.timeoutIntervalForRequest = requestTimeout
    config.timeoutIntervalForResource = requestTimeout
    config.httpAdditionalHeaders = [
      "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Safari/605.1.15",
      "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
    ]

    let delegate = SameHostRedirectDelegate(
      allowedHost: startHost,
      startedWithHTTPS: scheme == "https",
      maxRedirects: maxRedirects
    )
    let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
    defer { session.invalidateAndCancel() }

    var req = URLRequest(url: startURL, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: requestTimeout)
    req.httpMethod = "GET"

    let (asyncBytes, response): (URLSession.AsyncBytes, URLResponse)
    do {
      (asyncBytes, response) = try await session.bytes(for: req)
    } catch {
      if let redirectErr = delegate.lastRedirectError {
        throw redirectErr
      }
      throw StaticScannerError.networkFailure(error.localizedDescription)
    }

    guard let http = response as? HTTPURLResponse else {
      asyncBytes.task.cancel()
      throw StaticScannerError.invalidResponse
    }

    var cappedData = Data()
    cappedData.reserveCapacity(min(maxBodyBytes, 64 * 1024))
    var truncated = false
    do {
      for try await byte in asyncBytes {
        if Task.isCancelled {
          asyncBytes.task.cancel()
          throw CancellationError()
        }
        if cappedData.count >= maxBodyBytes {
          asyncBytes.task.cancel()
          truncated = true
          break
        }
        cappedData.append(byte)
      }
    } catch is CancellationError {
      asyncBytes.task.cancel()
      throw CancellationError()
    } catch {
      asyncBytes.task.cancel()
      if let redirectErr = delegate.lastRedirectError {
        throw redirectErr
      }
      throw StaticScannerError.networkFailure(error.localizedDescription)
    }

    let bodyString = String(data: cappedData, encoding: .utf8)
      ?? String(data: cappedData, encoding: .isoLatin1)
      ?? ""
    let finalURL = http.url?.absoluteString ?? startURL.absoluteString
    let contentType = http.value(forHTTPHeaderField: "Content-Type")
    let effectiveParent = parentHost ?? http.url?.host?.lowercased() ?? startHost

    return parseHTML(
      html: bodyString,
      finalURL: finalURL,
      statusCode: http.statusCode,
      contentType: contentType,
      responseHeaders: lowercasedHeaders(http.allHeaderFields),
      htmlTruncated: truncated,
      parentHost: effectiveParent
    )
  }

  /// Pure offline HTML parsing + CSS extraction + WAF detection + classification.
  /// Exposed directly for deterministic unit testing with zero network access.
  static func parseHTML(
    html: String,
    finalURL: String,
    statusCode: Int = 200,
    contentType: String? = "text/html",
    responseHeaders: [String: String] = [:],
    htmlTruncated: Bool = false,
    parentHost: String? = nil
  ) -> StaticScanResult {
    let waf = detectWAF(statusCode: statusCode, headers: responseHeaders, body: html)
    let baseURL = URL(string: finalURL)
    let effectiveParent = parentHost ?? baseURL?.host?.lowercased()

    let extracted = extractFromHTML(html, baseURL: baseURL)

    // Deduplicate extracted hosts while preserving stable order.
    var seenHosts = Set<String>()
    var uniqueHosts: [String] = []
    for raw in extracted.hosts {
      let bare = DomainNormalizer.stripWildcard(raw)
      guard let canonical = DomainNormalizer.canonicalizeDomain(bare),
        seenHosts.insert(canonical).inserted
      else { continue }
      uniqueHosts.append(canonical)
    }

    let classifications = uniqueHosts.map { host in
      DomainClassifier.classify(host, parentHost: effectiveParent)
    }

    return StaticScanResult(
      finalURL: URLSanitizer.sanitize(finalURL)?.sanitized ?? finalURL,
      statusCode: statusCode,
      contentType: contentType,
      wafSuspected: waf.suspected,
      wafReason: waf.reason,
      htmlTruncated: htmlTruncated,
      extractedHosts: uniqueHosts,
      sameHostStylesheetURLs: extracted.sameHostStylesheets,
      classifications: classifications
    )
  }

  /// Detects Cloudflare / ArvanCloud WAF challenges from status code, headers, and body.
  static func detectWAF(
    statusCode: Int,
    headers: [String: String],
    body: String
  ) -> WAFCheckResult {
    let lowerBody = body.lowercased()

    if let mitigated = headers["cf-mitigated"], mitigated.lowercased().contains("challenge") {
      return WAFCheckResult(suspected: true, reason: "Cloudflare challenge (cf-mitigated)")
    }
    if statusCode == 403 || statusCode == 429 || statusCode == 503 {
      if headers["cf-ray"] != nil {
        return WAFCheckResult(suspected: true, reason: "Cloudflare HTTP \(statusCode)")
      }
      if headers["ar-ray"] != nil || headers.keys.contains(where: { $0.hasPrefix("x-ar-") }) {
        return WAFCheckResult(suspected: true, reason: "ArvanCloud HTTP \(statusCode)")
      }
      for sig in wafStrongBodySignatures where lowerBody.contains(sig.token) {
        return WAFCheckResult(suspected: true, reason: "\(sig.label) (HTTP \(statusCode))")
      }
      for sig in wafBrandBodySignatures where lowerBody.contains(sig.token) {
        return WAFCheckResult(suspected: true, reason: "\(sig.label) (HTTP \(statusCode))")
      }
      return WAFCheckResult(suspected: true, reason: "HTTP \(statusCode) — possible WAF challenge")
    }

    for sig in wafStrongBodySignatures where lowerBody.contains(sig.token) {
      return WAFCheckResult(suspected: true, reason: sig.label)
    }

    let hasChallengePhrase = wafChallengePhrases.contains { lowerBody.contains($0) }
    if statusCode >= 400 || hasChallengePhrase {
      for sig in wafBrandBodySignatures where lowerBody.contains(sig.token) {
        return WAFCheckResult(
          suspected: true,
          reason: statusCode >= 400 ? "\(sig.label) (HTTP \(statusCode))" : sig.label
        )
      }
    }

    return WAFCheckResult(suspected: false, reason: nil)
  }

  /// Pure Swift O(N) single-pass CSS lexer extracting `@import` and `url(...)` targets.
  /// Handles comments `/* ... */`, single/double quotes, and unquoted URLs with zero regex backtracking.
  static func extractCSSURLs(from css: String, maxURLs: Int = maxCSSURLs) -> [String] {
    let bytes = Array(css.utf8)
    let count = bytes.count
    var i = 0
    var results: [String] = []
    results.reserveCapacity(min(count / 64, 64))

    while i < count && results.count < maxURLs {
      let b = bytes[i]

      // Skip CSS comments: /* ... */
      if b == 47 /* / */ && i + 1 < count && bytes[i + 1] == 42 /* * */ {
        i += 2
        while i + 1 < count && !(bytes[i] == 42 && bytes[i + 1] == 47) {
          i += 1
        }
        i = min(i + 2, count)
        continue
      }

      // Match @import (case-insensitive)
      if b == 64 /* @ */ && matchASCIIKeyword(bytes, at: i + 1, "import") {
        i += 7
        skipCSSWhitespaceAndComments(bytes, &i)
        if i < count && (bytes[i] == 34 /* " */ || bytes[i] == 39 /* ' */) {
          if let val = readQuotedString(bytes, &i) {
            appendCleanedCSSURL(val, to: &results, maxURLs: maxURLs)
          }
          continue
        }
        // Otherwise fall through so `url(...)` after `@import` is handled by the url branch.
        continue
      }

      // Match url( (case-insensitive), ensuring it's not part of a longer identifier like `myurl(`.
      if (b == 117 /* u */ || b == 85 /* U */)
        && matchASCIIKeyword(bytes, at: i, "url")
      {
        let prevIsIdent = i > 0 && isCSSIdentChar(bytes[i - 1])
        if !prevIsIdent {
          var j = i + 3
          if j < count && bytes[j] == 40 /* ( */ {
            j += 1
            skipCSSWhitespaceAndComments(bytes, &j)
            var rawURL: String?
            if j < count && (bytes[j] == 34 /* " */ || bytes[j] == 39 /* ' */) {
              rawURL = readQuotedString(bytes, &j)
              skipCSSWhitespaceAndComments(bytes, &j)
              if j < count && bytes[j] == 41 /* ) */ { j += 1 }
            } else {
              let start = j
              while j < count && bytes[j] != 41 /* ) */ {
                j += 1
              }
              if start < j {
                rawURL = String(bytes: bytes[start..<j], encoding: .utf8)
              }
              if j < count && bytes[j] == 41 { j += 1 }
            }
            if let rawURL {
              appendCleanedCSSURL(rawURL, to: &results, maxURLs: maxURLs)
            }
            i = j
            continue
          }
        }
      }

      i += 1
    }

    return results
  }

  // MARK: - libxml2 HTML Extraction

  private struct HTMLParseOutput {
    var hosts: [String] = []
    var sameHostStylesheets: [String] = []
  }

  private static func extractFromHTML(_ html: String, baseURL: URL?) -> HTMLParseOutput {
    var output = HTMLParseOutput()
    guard !html.isEmpty else { return output }

    let options = Int32(
      HTML_PARSE_NONET.rawValue
        | HTML_PARSE_NOERROR.rawValue
        | HTML_PARSE_NOWARNING.rawValue
        | HTML_PARSE_COMPACT.rawValue
        | HTML_PARSE_RECOVER.rawValue
    )

    let data = Array(html.utf8)
    let doc: htmlDocPtr? = data.withUnsafeBufferPointer { buf in
      guard let basePtr = buf.baseAddress else { return nil }
      return basePtr.withMemoryRebound(to: CChar.self, capacity: buf.count) { cPtr in
        htmlReadMemory(cPtr, Int32(buf.count), baseURL?.absoluteString, "UTF-8", options)
      }
    }
    guard let doc else { return output }
    defer { xmlFreeDoc(doc) }

    var effectiveBaseURL = baseURL
    var seenStylesheets = Set<String>()
    let pageHost = baseURL?.host?.lowercased()

    func recordURLString(_ raw: String, isStylesheet: Bool = false) {
      let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
      guard !trimmed.isEmpty,
        !trimmed.hasPrefix("data:"),
        !trimmed.hasPrefix("blob:"),
        !trimmed.hasPrefix("javascript:"),
        !trimmed.hasPrefix("mailto:"),
        !trimmed.hasPrefix("#")
      else { return }

      let candidate: URL?
      if trimmed.hasPrefix("//") {
        let scheme = effectiveBaseURL?.scheme ?? "https"
        candidate = URL(string: "\(scheme):\(trimmed)")
      } else {
        candidate = URL(string: trimmed, relativeTo: effectiveBaseURL)?.absoluteURL
      }

      guard let resolved = candidate,
        let scheme = resolved.scheme?.lowercased(),
        scheme == "http" || scheme == "https",
        let host = resolved.host?.lowercased()
      else { return }

      output.hosts.append(host)

      if isStylesheet,
        let pageHost,
        host == pageHost,
        output.sameHostStylesheets.count < maxSameHostStylesheets,
        seenStylesheets.insert(resolved.absoluteString).inserted
      {
        output.sameHostStylesheets.append(resolved.absoluteString)
      }
    }

    func recordSrcset(_ srcset: String) {
      // srcset items are comma-separated "<url> [descriptor]".
      let items = srcset.split(separator: ",")
      for item in items {
        let trimmed = item.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let urlPart = trimmed.split(whereSeparator: { $0.isWhitespace }).first else { continue }
        recordURLString(String(urlPart))
      }
    }

    func walk(_ node: xmlNodePtr?) {
      var cur = node
      while let n = cur {
        if n.pointee.type == XML_ELEMENT_NODE, let namePtr = n.pointee.name {
          let tag = String(cString: namePtr).lowercased()

          // Explicitly ignore navigation links and form actions.
          if tag != "a" && tag != "form" {
            switch tag {
            case "base":
              if let href = attributeValue(node: n, name: "href"),
                let parsed = URL(string: href, relativeTo: baseURL)?.absoluteURL
              {
                effectiveBaseURL = parsed
              }
            case "script":
              if let src = attributeValue(node: n, name: "src") {
                recordURLString(src)
              }
            case "link":
              let relRaw = attributeValue(node: n, name: "rel")?.lowercased() ?? ""
              let relTokens = relRaw.split(whereSeparator: { $0.isWhitespace }).map(String.init)
              let isRelevant = relTokens.contains { relevantLinkRels.contains($0) }
              if isRelevant, let href = attributeValue(node: n, name: "href") {
                let isSheet = relTokens.contains("stylesheet")
                recordURLString(href, isStylesheet: isSheet)
              }
            case "img":
              if let src = attributeValue(node: n, name: "src") { recordURLString(src) }
              if let srcset = attributeValue(node: n, name: "srcset") { recordSrcset(srcset) }
            case "source":
              if let src = attributeValue(node: n, name: "src") { recordURLString(src) }
              if let srcset = attributeValue(node: n, name: "srcset") { recordSrcset(srcset) }
            case "video":
              if let src = attributeValue(node: n, name: "src") { recordURLString(src) }
              if let poster = attributeValue(node: n, name: "poster") { recordURLString(poster) }
            case "audio", "iframe":
              if let src = attributeValue(node: n, name: "src") { recordURLString(src) }
            case "object":
              if let dataAttr = attributeValue(node: n, name: "data") { recordURLString(dataAttr) }
            case "style":
              if let contentPtr = xmlNodeGetContent(n) {
                defer { xmlFree(contentPtr) }
                let cssText = String(cString: contentPtr)
                for u in extractCSSURLs(from: cssText) {
                  recordURLString(u)
                }
              }
            default:
              break
            }

            // Inline style attribute on any allowed element.
            if let inlineStyle = attributeValue(node: n, name: "style") {
              for u in extractCSSURLs(from: inlineStyle) {
                recordURLString(u)
              }
            }
          }

          if let children = n.pointee.children {
            walk(children)
          }
        }
        cur = n.pointee.next
      }
    }

    if let root = xmlDocGetRootElement(doc) {
      walk(root)
    }

    return output
  }

  private static func attributeValue(node: xmlNodePtr, name: String) -> String? {
    guard let prop = name.withCString({ xmlGetProp(node, UnsafeRawPointer($0).assumingMemoryBound(to: xmlChar.self)) })
    else { return nil }
    defer { xmlFree(prop) }
    return String(cString: prop)
  }

  // MARK: - CSS Lexer Helpers

  private static func matchASCIIKeyword(_ bytes: [UInt8], at idx: Int, _ lowerKeyword: String) -> Bool {
    let kw = Array(lowerKeyword.utf8)
    guard idx + kw.count <= bytes.count else { return false }
    for k in 0..<kw.count {
      var b = bytes[idx + k]
      if b >= 65 && b <= 90 { b += 32 }  // ASCII tolower
      if b != kw[k] { return false }
    }
    return true
  }

  private static func isCSSIdentChar(_ b: UInt8) -> Bool {
    (97...122).contains(b) || (65...90).contains(b) || (48...57).contains(b) || b == 45 || b == 95
  }

  private static func skipCSSWhitespaceAndComments(_ bytes: [UInt8], _ i: inout Int) {
    let count = bytes.count
    while i < count {
      let b = bytes[i]
      if b == 32 || b == 9 || b == 10 || b == 13 || b == 12 {
        i += 1
      } else if b == 47 && i + 1 < count && bytes[i + 1] == 42 {
        i += 2
        while i + 1 < count && !(bytes[i] == 42 && bytes[i + 1] == 47) {
          i += 1
        }
        i = min(i + 2, count)
      } else {
        break
      }
    }
  }

  private static func readQuotedString(_ bytes: [UInt8], _ i: inout Int) -> String? {
    guard i < bytes.count else { return nil }
    let quote = bytes[i]
    i += 1
    let start = i
    while i < bytes.count {
      if bytes[i] == 92 /* \ */ {
        i = min(i + 2, bytes.count)
        continue
      }
      if bytes[i] == quote {
        let out = String(bytes: bytes[start..<i], encoding: .utf8)
        i += 1
        return out
      }
      i += 1
    }
    return nil
  }

  private static func appendCleanedCSSURL(_ raw: String, to results: inout [String], maxURLs: Int) {
    guard results.count < maxURLs else { return }
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty,
      !trimmed.lowercased().hasPrefix("data:"),
      !trimmed.hasPrefix("#")
    else { return }
    results.append(trimmed)
  }

  private static func lowercasedHeaders(_ raw: [AnyHashable: Any]) -> [String: String] {
    var out: [String: String] = [:]
    for (k, v) in raw {
      out[String(describing: k).lowercased()] = String(describing: v)
    }
    return out
  }
}

private final class SameHostRedirectDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
  private let allowedHost: String
  private let startedWithHTTPS: Bool
  private let maxRedirects: Int
  private let lock = NSLock()
  private var redirectCount = 0
  private var _lastRedirectError: StaticScannerError?

  var lastRedirectError: StaticScannerError? {
    lock.lock()
    defer { lock.unlock() }
    return _lastRedirectError
  }

  private func setRedirectError(_ err: StaticScannerError) {
    lock.lock()
    _lastRedirectError = err
    lock.unlock()
  }

  init(allowedHost: String, startedWithHTTPS: Bool, maxRedirects: Int) {
    self.allowedHost = Self.stripWWW(allowedHost)
    self.startedWithHTTPS = startedWithHTTPS
    self.maxRedirects = maxRedirects
  }

  func urlSession(
    _ session: URLSession,
    task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest,
    completionHandler: @escaping (URLRequest?) -> Void
  ) {
    lock.lock()
    redirectCount += 1
    let exceeded = redirectCount > maxRedirects
    lock.unlock()
    if exceeded {
      setRedirectError(.tooManyRedirects)
      completionHandler(nil)
      return
    }
    guard let nextURL = request.url,
      let scheme = nextURL.scheme?.lowercased(),
      let nextHost = nextURL.host?.lowercased()
    else {
      setRedirectError(.invalidURL)
      completionHandler(nil)
      return
    }
    if scheme != "http" && scheme != "https" {
      setRedirectError(.unsupportedScheme)
      completionHandler(nil)
      return
    }
    if startedWithHTTPS && scheme == "http" {
      setRedirectError(.httpsDowngrade)
      completionHandler(nil)
      return
    }
    if URLSanitizer.isDisallowedScanHost(nextHost) {
      setRedirectError(.disallowedHost(nextHost))
      completionHandler(nil)
      return
    }
    if Self.stripWWW(nextHost) != allowedHost {
      setRedirectError(.crossHostRedirect)
      completionHandler(nil)
      return
    }
    completionHandler(request)
  }

  private static func stripWWW(_ host: String) -> String {
    let lower = host.lowercased()
    return lower.hasPrefix("www.") ? String(lower.dropFirst(4)) : lower
  }
}
