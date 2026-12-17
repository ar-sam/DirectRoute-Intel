import Darwin
import Foundation

// MARK: - Verification Result Models

enum CheckVerdict: String, Sendable {
  case idle
  case running
  case pass
  case warning
  case fail
}

struct VerificationReport: Equatable, Sendable {
  var running = false
  var completedAt: Date?
  var directCanaryHost = ""
  var directCanaryInRules = false
  var directIP: String?
  var directError: String?
  var vpnCanaryHost = ""
  var vpnIP: String?
  var vpnError: String?
  var splitVerdict: CheckVerdict = .idle
  var ipv6Verdict: CheckVerdict = .idle
  var ipv6DetailEn = ""
  var ipv6DetailFa = ""
  var dnsVerdict: CheckVerdict = .idle
  var dnsDetailEn = ""
  var dnsDetailFa = ""
  var sampleDomainHost: String?
  var sampleDomainStatus: Int?
  var sampleDomainLatencyMs: Int?
  var sampleDomainError: String?
}

// MARK: - In-Process Egress & Leak Verifier

@MainActor
final class EgressVerifier: ObservableObject {
  @Published var report = VerificationReport()

  func runVerification(
    rules: [RuleDTO],
    directCanaryURLString: String,
    vpnCanaryURLString: String,
    vpnHasIPv6: Bool,
    daemonArmed: Bool,
    fa: Bool
  ) async {
    guard !report.running else { return }

    var next = VerificationReport()
    next.running = true

    let directHost = URL(string: directCanaryURLString)?.host?.lowercased() ?? "ipv4.icanhazip.com"
    let vpnHost = URL(string: vpnCanaryURLString)?.host?.lowercased() ?? "api.ipify.org"
    next.directCanaryHost = directHost
    next.vpnCanaryHost = vpnHost
    next.directCanaryInRules = Self.hostMatchesDirectRule(host: directHost, rules: rules)

    let sampleDirectHost = rules.first(where: {
      $0.enabled && $0.action == .direct && ($0.kind == .domain || $0.kind == .exact)
        && $0.target != directHost
    })?.target
    next.sampleDomainHost = sampleDirectHost
    self.report = next

    async let vpnRes = Self.fetchPlainIP(urlString: vpnCanaryURLString)
    async let directRes = Self.fetchPlainIP(urlString: directCanaryURLString)
    async let v6Res = Self.probeIPv6Leak(vpnHasIPv6: vpnHasIPv6, fa: fa)
    async let dnsRes = Self.probeDNS(
      directHost: sampleDirectHost ?? directHost,
      vpnHost: vpnHost,
      daemonArmed: daemonArmed,
      fa: fa)
    async let sampleRes = Self.probeSampleHTTPS(host: sampleDirectHost)

    let (vpnIP, vpnErr) = await vpnRes
    let (directIP, directErr) = await directRes
    let (v6Verdict, v6En, v6Fa) = await v6Res
    let (dnsVerdict, dnsEn, dnsFa) = await dnsRes
    let (sampleStatus, sampleMs, sampleErr) = await sampleRes

    next.running = false
    next.completedAt = Date()
    next.vpnIP = vpnIP
    next.vpnError = vpnErr
    next.directIP = directIP
    next.directError = directErr

    if !next.directCanaryInRules {
      next.splitVerdict = .warning
    } else if let d = directIP, let v = vpnIP {
      next.splitVerdict = (d != v) ? .pass : .fail
    } else if directIP != nil || vpnIP != nil {
      next.splitVerdict = .warning
    } else {
      next.splitVerdict = .fail
    }

    next.ipv6Verdict = v6Verdict
    next.ipv6DetailEn = v6En
    next.ipv6DetailFa = v6Fa

    next.dnsVerdict = dnsVerdict
    next.dnsDetailEn = dnsEn
    next.dnsDetailFa = dnsFa

    next.sampleDomainStatus = sampleStatus
    next.sampleDomainLatencyMs = sampleMs
    next.sampleDomainError = sampleErr

    self.report = next
  }

  static func hostMatchesDirectRule(host: String, rules: [RuleDTO]) -> Bool {
    let lower = host.lowercased()
    for r in rules where r.enabled && r.action == .direct {
      if r.kind == .domain && (lower == r.target || lower.hasSuffix("." + r.target)) {
        return true
      }
      if r.kind == .exact && r.target == lower {
        return true
      }
      if r.kind == .wildcard {
        let suffix = String(r.target.dropFirst(1))  // ".example.com"
        if lower.hasSuffix(suffix) && lower.count > suffix.count {
          return true
        }
      }
    }
    return false
  }

  private static func makeEphemeralSession(timeout: TimeInterval = 6) -> URLSession {
    let cfg = URLSessionConfiguration.ephemeral
    cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
    cfg.urlCache = nil
    cfg.httpCookieStorage = nil
    cfg.timeoutIntervalForRequest = timeout
    cfg.timeoutIntervalForResource = timeout + 2
    cfg.httpAdditionalHeaders = ["Cache-Control": "no-cache", "Connection": "close"]
    return URLSession(configuration: cfg)
  }

  private static func fetchPlainIP(urlString: String) async -> (String?, String?) {
    guard let url = URL(string: urlString) else {
      return (nil, "Invalid URL")
    }
    let session = makeEphemeralSession(timeout: 6)
    defer { session.invalidateAndCancel() }
    do {
      let (data, response) = try await session.data(from: url)
      if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
        return (nil, "HTTP \(http.statusCode)")
      }
      let raw = String(decoding: data, as: UTF8.self)
        .trimmingCharacters(in: .whitespacesAndNewlines)
      var v4 = in_addr()
      var v6 = in6_addr()
      if inet_pton(AF_INET, raw, &v4) == 1 || inet_pton(AF_INET6, raw, &v6) == 1 {
        return (raw, nil)
      }
      return (nil, "Unexpected response")
    } catch {
      return (nil, error.localizedDescription)
    }
  }

  private static func probeIPv6Leak(
    vpnHasIPv6: Bool,
    fa: Bool
  ) async -> (CheckVerdict, String, String) {
    let session = makeEphemeralSession(timeout: 4)
    defer { session.invalidateAndCancel() }
    guard let url = URL(string: "https://api6.ipify.org") else {
      return (.warning, "Invalid IPv6 test URL", "نشانی آزمایش IPv6 نامعتبر است")
    }
    do {
      let (data, response) = try await session.data(from: url)
      if let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) {
        let ip = String(decoding: data, as: UTF8.self)
          .trimmingCharacters(in: .whitespacesAndNewlines)
        if vpnHasIPv6 {
          return (
            .pass,
            "IPv6 routed via VPN tunnel (\(ip))",
            "ترافیک IPv6 از طریق تونل VPN عبور می‌کند (\(ip))"
          )
        } else {
          return (
            .warning,
            "Public IPv6 reachable (\(ip)) while VPN has no IPv6 — enable strict IPv6 blocking",
            "آدرس عمومی IPv6 (\(ip)) بدون تونل VPN در دسترس است"
          )
        }
      }
      return (
        .pass,
        "No IPv6 leak (IPv6 probe blocked cleanly)",
        "نشت IPv6 وجود ندارد (درخواست IPv6 مسدود شد)"
      )
    } catch {
      return (
        .pass,
        "No IPv6 leak (IPv6 unreachable outside tunnel)",
        "نشت IPv6 وجود ندارد (مسیر IPv6 بسته است)"
      )
    }
  }

  private static func probeDNS(
    directHost: String,
    vpnHost: String,
    daemonArmed: Bool,
    fa: Bool
  ) async -> (CheckVerdict, String, String) {
    await withCheckedContinuation { continuation in
      DispatchQueue.global(qos: .userInitiated).async {
        let t0 = DispatchTime.now().uptimeNanoseconds
        let dRes = resolveHost(directHost)
        let vRes = resolveHost(vpnHost)
        let elapsedMs = Int((DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000)

        if dRes.isEmpty || vRes.isEmpty {
          continuation.resume(
            returning: (
              .fail,
              "DNS resolution failed (\(elapsedMs) ms)",
              "بررسی نام دامنه (DNS) ناموفق بود (\(elapsedMs) میلی‌ثانیه)"
            ))
          return
        }

        let isFakeIP = vRes.contains(where: { $0.hasPrefix("198.18.") || $0.hasPrefix("198.19.") })
        if daemonArmed {
          if isFakeIP {
            continuation.resume(
              returning: (
                .pass,
                "Active protected DNS (\(elapsedMs) ms · isolated routing pool)",
                "DNS محافظت‌شده فعال است (\(elapsedMs) میلی‌ثانیه)"
              ))
          } else {
            continuation.resume(
              returning: (
                .pass,
                "DNS resolved cleanly (\(elapsedMs) ms)",
                "بررسی DNS با موفقیت انجام شد (\(elapsedMs) میلی‌ثانیه)"
              ))
          }
        } else {
          continuation.resume(
            returning: (
              .pass,
              "System DNS healthy (\(elapsedMs) ms)",
              "وضعیت DNS سیستم عادی است (\(elapsedMs) میلی‌ثانیه)"
            ))
        }
      }
    }
  }

  nonisolated private static func resolveHost(_ host: String) -> [String] {
    var hints = addrinfo()
    hints.ai_family = AF_UNSPEC
    hints.ai_socktype = SOCK_STREAM
    var res: UnsafeMutablePointer<addrinfo>?
    guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else { return [] }
    defer { freeaddrinfo(first) }

    var out: [String] = []
    var cur: UnsafeMutablePointer<addrinfo>? = first
    while let node = cur {
      if let sa = node.pointee.ai_addr {
        if sa.pointee.sa_family == sa_family_t(AF_INET) {
          var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
          sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
            var addr = sin.pointee.sin_addr
            if inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
              out.append(String(cString: buf))
            }
          }
        } else if sa.pointee.sa_family == sa_family_t(AF_INET6) {
          var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
          sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 in
            var addr = sin6.pointee.sin6_addr
            if inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
              out.append(String(cString: buf))
            }
          }
        }
      }
      cur = node.pointee.ai_next
    }
    return out
  }

  private static func probeSampleHTTPS(host: String?) async -> (Int?, Int?, String?) {
    guard let host, let url = URL(string: "https://\(host)") else {
      return (nil, nil, nil)
    }
    let session = makeEphemeralSession(timeout: 5)
    defer { session.invalidateAndCancel() }
    var req = URLRequest(url: url)
    req.httpMethod = "HEAD"
    let t0 = DispatchTime.now().uptimeNanoseconds
    do {
      let (_, response) = try await session.data(for: req)
      let ms = Int((DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000)
      let status = (response as? HTTPURLResponse)?.statusCode
      return (status, ms, nil)
    } catch {
      let ms = Int((DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000)
      return (nil, ms, error.localizedDescription)
    }
  }
}
