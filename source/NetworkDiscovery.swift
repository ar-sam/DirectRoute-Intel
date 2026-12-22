import AppKit
import Darwin
import Foundation
import SystemConfiguration

// MARK: - Read-Only Local Network & VPN Discovery (Offline / Fallback Inspection)

struct LocalNetworkSnapshot: Equatable, Sendable {
  var activeVPN: ActiveVPNInfo
  var physicalInterface: String?
  var physicalGateway: String?
  var littleSnitchDetected: Bool
  var hasPhysicalIPv6: Bool
}

enum NetworkDiscovery {
  private static let physicalIFRegex = try! NSRegularExpression(pattern: "^(en|bridge)[0-9]+$")
  private static let vpnAnyIFRegex = try! NSRegularExpression(pattern: "^(utun|ipsec|ppp)[0-9]+$")
  private static let vpnIPSecPPPRegex = try! NSRegularExpression(pattern: "^(ipsec|ppp)[0-9]+$")
  private static let utunIFRegex = try! NSRegularExpression(pattern: "^utun[0-9]+$")

  private static func matches(_ regex: NSRegularExpression, _ value: String) -> Bool {
    let range = NSRange(value.startIndex..<value.endIndex, in: value)
    return regex.firstMatch(in: value, range: range) != nil
  }

  static func captureSnapshot() -> LocalNetworkSnapshot {
    let store = SCDynamicStoreCreate(nil, "DirectRoute.Discovery" as CFString, nil, nil)
    func readState(_ key: String) -> [String: Any] {
      guard let store else { return [:] }
      return (SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any]) ?? [:]
    }

    let globalV4 = readState("State:/Network/Global/IPv4")
    let primaryIface = globalV4["PrimaryInterface"] as? String
    let primaryService = globalV4["PrimaryService"] as? String
    let proxies = (store.flatMap { SCDynamicStoreCopyProxies($0) as? [String: Any] }) ?? [:]

    // Inspect running applications without spawning subprocesses
    let runningApps = NSWorkspace.shared.runningApplications
    let runningNames = runningApps.compactMap { $0.localizedName?.lowercased() }
    let runningBundles = runningApps.compactMap { $0.bundleIdentifier?.lowercased() }

    let littleSnitch =
      runningBundles.contains(where: { $0.contains("littlesnitch") || $0.contains("obdev") })
      || runningNames.contains(where: { $0.contains("little snitch") })
      || FileManager.default.fileExists(
        atPath: "/Library/Application Support/Objective Development/Little Snitch")

    // Physical interface detection
    var phyIface: String?
    var phyRouter: String?
    if let prefs = SCPreferencesCreate(nil, "DirectRoute.Discovery" as CFString, nil),
      let set = SCNetworkSetCopyCurrent(prefs),
      let services = SCNetworkSetCopyServices(set) as? [SCNetworkService]
    {
      let order = SCNetworkSetGetServiceOrder(set) as? [String] ?? []
      var candidates: [(orderIdx: Int, bsd: String, router: String?)] = []
      for svc in services where SCNetworkServiceGetEnabled(svc) {
        guard let intf = SCNetworkServiceGetInterface(svc),
          let bsd = SCNetworkInterfaceGetBSDName(intf) as String?,
          matches(physicalIFRegex, bsd),
          let sid = SCNetworkServiceGetServiceID(svc) as String?
        else { continue }
        let v4 = readState("State:/Network/Service/\(sid)/IPv4")
        let v6 = readState("State:/Network/Service/\(sid)/IPv6")
        if v4["Router"] != nil || v6["Router"] != nil {
          let idx = order.firstIndex(of: sid) ?? Int.max
          candidates.append((idx, bsd, v4["Router"] as? String))
        }
      }
      if let best = candidates.sorted(by: { $0.orderIdx < $1.orderIdx }).first {
        phyIface = best.bsd
        phyRouter = best.router
      }
    }

    // Active VPN interfaces via getifaddrs
    let activeIfaces = listUpInterfaces()
    let hasPhysicalIPv6 = phyIface.map { iface in
      activeIfaces[iface]?.hasGlobalIPv6 ?? false
    } ?? false

    // Identify VPN
    let vpn = detectVPN(
      primaryIface: primaryIface,
      primaryService: primaryService,
      readState: readState,
      proxies: proxies,
      runningNames: runningNames,
      runningBundles: runningBundles,
      activeIfaces: activeIfaces
    )

    return LocalNetworkSnapshot(
      activeVPN: vpn,
      physicalInterface: phyIface,
      physicalGateway: phyRouter,
      littleSnitchDetected: littleSnitch,
      hasPhysicalIPv6: hasPhysicalIPv6
    )
  }

  private struct IfaceFlags {
    var hasIPv4 = false
    var hasGlobalIPv6 = false
    var ipv4Addresses: [String] = []
  }

  private static func listUpInterfaces() -> [String: IfaceFlags] {
    var map: [String: IfaceFlags] = [:]
    var ifap: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&ifap) == 0, let first = ifap else { return map }
    defer { freeifaddrs(first) }

    var ptr: UnsafeMutablePointer<ifaddrs>? = first
    while let cur = ptr {
      let flags = Int32(cur.pointee.ifa_flags)
      let isUp = (flags & IFF_UP) != 0 && (flags & IFF_RUNNING) != 0
      if isUp, let addr = cur.pointee.ifa_addr {
        let name = String(cString: cur.pointee.ifa_name)
        var entry = map[name] ?? IfaceFlags()
        let family = Int32(addr.pointee.sa_family)
        if family == AF_INET {
          entry.hasIPv4 = true
          var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
          addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
            var ip = sin.pointee.sin_addr
            if inet_ntop(AF_INET, &ip, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
              entry.ipv4Addresses.append(String(cString: buf))
            }
          }
        } else if family == AF_INET6 {
          addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 in
            let bytes = withUnsafeBytes(of: sin6.pointee.sin6_addr) { Array($0) }
            // Global unicast IPv6 starts with 2000::/3 (0x20..0x3f)
            if bytes.count == 16 && (bytes[0] & 0xE0) == 0x20 {
              entry.hasGlobalIPv6 = true
            }
          }
        }
        map[name] = entry
      }
      ptr = cur.pointee.ifa_next
    }
    return map
  }

  private static func isLocalPortListening(_ port: UInt16) -> Bool {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return false }
    defer { close(fd) }

    var tv = timeval(tv_sec: 0, tv_usec: 80_000)
    _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = port.bigEndian
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")

    let res = withUnsafePointer(to: &addr) { ptr in
      ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
        Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
      }
    }
    return res == 0
  }

  private static func detectVPN(
    primaryIface: String?,
    primaryService: String?,
    readState: (String) -> [String: Any],
    proxies: [String: Any],
    runningNames: [String],
    runningBundles: [String],
    activeIfaces: [String: IfaceFlags]
  ) -> ActiveVPNInfo {
    let hasHappApp =
      runningNames.contains(where: { $0.contains("happ") })
      || runningBundles.contains(where: { $0.contains("happ") })
    let hasOpenVPN =
      runningNames.contains(where: { $0.contains("openvpn") })
      || runningBundles.contains(where: { $0.contains("openvpn") })
    let hasAmnezia =
      runningNames.contains(where: { $0.contains("amnezia") })
      || runningBundles.contains(where: { $0.contains("amnezia") })
    let hasWireGuard =
      runningNames.contains(where: { $0.contains("wireguard") })
      || runningBundles.contains(where: { $0.contains("wireguard") })

    let vpnIface =
      (primaryIface.map { matches(vpnAnyIFRegex, $0) } == true)
      ? primaryIface
      : activeIfaces.keys.sorted().first(where: {
        matches(vpnIPSecPPPRegex, $0)
          && (activeIfaces[$0]?.hasIPv4 ?? false)
      })
      ?? activeIfaces.keys.sorted().first(where: {
        matches(utunIFRegex, $0)
          && (activeIfaces[$0]?.ipv4Addresses.contains(where: { !$0.hasPrefix("169.254.") })
            ?? false)
      })

    if let iface = vpnIface {
      let hasV6 = activeIfaces[iface]?.hasGlobalIPv6 ?? false
      if iface.hasPrefix("ipsec") || iface.hasPrefix("ppp") {
        return ActiveVPNInfo(
          kind: .ikev2, name: "IKEv2", interfaceName: iface, hasIPv6: hasV6)
      }
      if hasAmnezia {
        return ActiveVPNInfo(
          kind: .amnezia, name: "AmneziaVPN", interfaceName: iface, hasIPv6: hasV6)
      }
      if hasOpenVPN {
        return ActiveVPNInfo(
          kind: .openvpn, name: "OpenVPN", interfaceName: iface, hasIPv6: hasV6)
      }
      if hasWireGuard {
        return ActiveVPNInfo(
          kind: .wireguard, name: "WireGuard", interfaceName: iface, hasIPv6: hasV6)
      }

      // Check Happ TUN indicators (Fake-IP DNS 198.18.x.x or running Happ app)
      var isHappFakeIPDNS = false
      if let primaryService {
        let dns = readState("State:/Network/Service/\(primaryService)/DNS")
        if let servers = dns["ServerAddresses"] as? [String],
          servers.contains(where: { $0.hasPrefix("198.18.") || $0.hasPrefix("198.19.") })
        {
          isHappFakeIPDNS = true
        }
      }
      if hasHappApp || isHappFakeIPDNS {
        return ActiveVPNInfo(
          kind: .happTun, name: "Happ TUN", interfaceName: iface, hasIPv6: hasV6)
      }

      return ActiveVPNInfo(
        kind: .other, name: "VPN (\(iface))", interfaceName: iface, hasIPv6: hasV6)
    }

    // Check Proxy-Mode VPN (e.g. Happ Proxy 10808 / 10820)
    let socksEnabled = (proxies["SOCKSEnable"] as? NSNumber)?.intValue == 1
    let httpsEnabled = (proxies["HTTPSEnable"] as? NSNumber)?.intValue == 1
    let socksPort = proxies["SOCKSPort"] as? Int
    let httpsPort = proxies["HTTPSPort"] as? Int
    let socksHost = proxies["SOCKSProxy"] as? String
    let httpsHost = proxies["HTTPSProxy"] as? String

    if socksEnabled, socksHost == "127.0.0.1" || socksHost == "localhost",
      let port = socksPort, port == 10808 || port == 10820 || hasHappApp
    {
      return ActiveVPNInfo(kind: .happProxy, name: "Happ Proxy", proxyPort: port)
    }
    if httpsEnabled, httpsHost == "127.0.0.1" || httpsHost == "localhost",
      let port = httpsPort, port == 10808 || port == 10820 || hasHappApp
    {
      return ActiveVPNInfo(kind: .happProxy, name: "Happ Proxy", proxyPort: port)
    }
    if hasHappApp && isLocalPortListening(10808) {
      return ActiveVPNInfo(kind: .happProxy, name: "Happ Proxy", proxyPort: 10808)
    }
    if hasHappApp && isLocalPortListening(10820) {
      return ActiveVPNInfo(kind: .happProxy, name: "Happ Proxy", proxyPort: 10820)
    }

    return ActiveVPNInfo(kind: .none, name: "None")
  }
}
