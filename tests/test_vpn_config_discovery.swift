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
struct VPNConfigDiscoveryTestRunner {
  static func main() throws {
    testStrictFQDNAndCDNDenylist()
    testOpenVPNExtraction()
    testWireGuardAndGenericExtraction()
    try testMaliciousProfileGuards()

    if failures > 0 {
      fputs("VPNConfigDiscoveryTests: \(failures) check(s) FAILED\n", stderr)
      exit(1)
    }
    print("VPNConfigDiscoveryTests: ALL PASS")
  }

  private static func testStrictFQDNAndCDNDenylist() {
    check(VPNConfigDiscovery.isValidVPNEndpointDomain("us.v2server.arthemis1994.com"), "valid FQDN")
    check(VPNConfigDiscovery.isValidVPNEndpointDomain("vpn-01.example.org."), "trailing dot valid FQDN")
    check(!VPNConfigDiscovery.isValidVPNEndpointDomain("194.39.254.87"), "reject IPv4 literal")
    check(!VPNConfigDiscovery.isValidVPNEndpointDomain("2001:db8::1"), "reject IPv6 literal")
    check(!VPNConfigDiscovery.isValidVPNEndpointDomain("localhost"), "reject localhost")
    check(!VPNConfigDiscovery.isValidVPNEndpointDomain("router.local"), "reject .local")
    check(!VPNConfigDiscovery.isValidVPNEndpointDomain("*.example.com"), "reject wildcard")
    check(!VPNConfigDiscovery.isValidVPNEndpointDomain("-bad.example.com"), "reject leading hyphen")
    check(!VPNConfigDiscovery.isValidVPNEndpointDomain("example.123"), "reject numeric TLD")
    check(!VPNConfigDiscovery.isValidVPNEndpointDomain("singlelabel"), "reject single label")

    checkEqual(VPNConfigDiscovery.normalizeAcceptedDomain("google.com"), nil, "deny google.com")
    checkEqual(VPNConfigDiscovery.normalizeAcceptedDomain("api.googleapis.com"), nil, "deny googleapis.com subdomain")
    checkEqual(VPNConfigDiscovery.normalizeAcceptedDomain("cloudflare.com"), nil, "deny cloudflare.com")
    checkEqual(VPNConfigDiscovery.normalizeAcceptedDomain("s3.amazonaws.com"), nil, "deny amazonaws.com")
    checkEqual(VPNConfigDiscovery.normalizeAcceptedDomain("github.com"), nil, "deny github.com")
    checkEqual(
      VPNConfigDiscovery.normalizeAcceptedDomain("us.v2server.arthemis1994.com"),
      "us.v2server.arthemis1994.com",
      "accept legitimate VPN server FQDN"
    )
  }

  private static func testOpenVPNExtraction() {
    let ovpn = """
    # comment
    remote us.v2server.arthemis1994.com 1194 udp
    remote google.com 443 tcp
    remote 194.39.254.87 443 tcp
    remote eu.my-private-vpn.net 443 tcp
    remote eu.my-private-vpn.net 1194 udp
    """
    let extracted = VPNConfigDiscovery.extractFromOpenVPN(content: ovpn)
    checkEqual(
      extracted,
      ["us.v2server.arthemis1994.com", "eu.my-private-vpn.net"],
      "OpenVPN filters comments, IPs, CDN denylist, and deduplicates"
    )
  }

  private static func testWireGuardAndGenericExtraction() {
    let wg = """
    [Interface]
    Address = 10.8.0.2/32
    [Peer]
    Endpoint = wg.my-private-vpn.net:51820
    Endpoint = [2001:db8::1]:51820
    Endpoint = cloudflare.com:443
    """
    checkEqual(
      VPNConfigDiscovery.extractFromWireGuard(content: wg),
      ["wg.my-private-vpn.net"],
      "WireGuard extracts valid FQDN endpoint and rejects IPv6 & CDN"
    )

    let json = """
    {
      "outbounds": [
        { "settings": { "vnext": [{ "address": "edge.custom-proxy.org", "port": 443 }] } },
        { "server": "dns.google.com", "port": 443 },
        { "server": "127.0.0.1", "port": 10808 }
      ]
    }
    """
    checkEqual(
      VPNConfigDiscovery.extractFromGenericConfig(content: json),
      ["edge.custom-proxy.org"],
      "JSON config extracts valid FQDN and filters CDN/IP"
    )
  }

  private static func testMaliciousProfileGuards() throws {
    let fm = FileManager.default
    let tmpRoot = fm.temporaryDirectory.appendingPathComponent("dr-t05-\(UUID().uuidString)")
    defer { try? fm.removeItem(at: tmpRoot) }

    let ovpnDir = tmpRoot.appendingPathComponent("Library/Application Support/OpenVPN Connect/profiles")
    try fm.createDirectory(at: ovpnDir, withIntermediateDirectories: true)

    // 1. Valid profile
    let validFile = ovpnDir.appendingPathComponent("good.ovpn")
    try "remote good.private-vpn.example\nremote google.com 443\n".write(
      to: validFile, atomically: true, encoding: .utf8
    )

    // 2. Symlink pointing to another file containing a secret/poison domain
    let secretTarget = tmpRoot.appendingPathComponent("secret.ovpn")
    try "remote symlink-target.evil.example\n".write(
      to: secretTarget, atomically: true, encoding: .utf8
    )
    let symlinkFile = ovpnDir.appendingPathComponent("evil-link.ovpn")
    try fm.createSymbolicLink(at: symlinkFile, withDestinationURL: secretTarget)
    check(
      VPNConfigDiscovery.readBoundedRegularFile(atPath: symlinkFile.path) == nil,
      "readBoundedRegularFile refuses symlink via O_NOFOLLOW"
    )

    // 3. Oversized (> 256 KB) file
    let hugeFile = ovpnDir.appendingPathComponent("huge.ovpn")
    var hugeText = "remote huge-file.evil.example\n"
    hugeText += String(repeating: "# padding\n", count: 30_000)  // ~300 KB
    try hugeText.write(to: hugeFile, atomically: true, encoding: .utf8)
    check(
      VPNConfigDiscovery.readBoundedRegularFile(atPath: hugeFile.path) == nil,
      "readBoundedRegularFile refuses files > 256 KB"
    )

    // 4. Full discoverDomains scan only returns good.private-vpn.example
    let discovered = VPNConfigDiscovery.discoverDomains(homeDirectory: tmpRoot)
    checkEqual(
      discovered,
      ["good.private-vpn.example"],
      "discoverDomains ignores symlink, oversized file, and google.com"
    )
  }
}
