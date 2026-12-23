# DirectRoute 1.2.1 for Intel macOS 12+

[فارسی](README-fa.md) · [Technical Audit (FA)](AUDIT-fa.md) · [Releases](https://github.com/ar-sam/DirectRoute-Intel/releases/latest)

DirectRoute is a native Intel macOS (`x86_64`, macOS 12.0+) split-tunneling utility built so selected websites and services (such as Iranian banking portals, government services, and local platforms) bypass your VPN directly over your physical connection, while all other TCP, UDP, DNS, QUIC, and WebRTC traffic remains protected inside your active VPN.

## What's New in v1.2.1 (VPN Reconnect Anti-Lockout)
- **Dedicated VPN Bypass DNS (`VPNBypassDomainSet` & `LearnedVPNBypassSet`):** Returns Real IPs (`TTL <= 60s`, DoH/DoT `1.5s` timeout → `en0` DHCP DNS fallback with targeted sinkhole filtering) for VPN server hostnames across all states (`Armed`, `Grace`, `FailClosed`), guarded by a multi-tenant CDN denylist and LRU-256 / 24h eviction.
- **Unprivileged Config Discovery (`VPNConfigDiscovery.swift`):** Safely extracts server FQDNs (`O_NOFOLLOW`, `256 KB` cap, strict FQDN regex) from OpenVPN Connect `.ovpn`, WireGuard/AmneziaWG, and Happ/Clash/sing-box/xray configs, plus editable `vpnBypassDomains` in Settings.
- **Dual Reactive Hooks (`Hook B1` & `Hook B2`) & Adaptive Fake-IP TTL:** Removes the `!isFakeIP` skip across all 3 VPN-exemption paths in `stack.go` (promoting Fake-IP domains, sending TCP `RST` / ICMPv4 Port Unreachable, and rate-limited DNS flush); intercepts bogus `/32` `AF_ROUTE` `RTM_ADD` entries inside the Fake-IP range; adds IPsec/IKEv2 bypass (ESP `50`, UDP `500`/`4500`); sets Fake-IP TTL to `5s` when `Armed` and `1s` in `Grace`/`FailClosed`.
- **Edge-Triggered Transition FSM & Sleep/Wake:** Enters `Grace` strictly on the `Armed → dropped` edge (eliminating repeated `AF_ROUTE` timer resets and CPU spikes), filters `/32` host-route noise, freezes grace timers on `PowerWillSleep`, and recovers cleanly on `PowerDidWake`.
- **3-Tier VPN Classifier, Watchdog & Honest Recovery UX:** Expands `proc.go` exemptions (`neagent`, `nesessionmanager`, `racoon`, `amneziavpn`, `charon`, `wireguard`, `tailscaled`, `mullvad-daemon`, `hiddify`, `*.appex`, `proc_pidpath` matching, `2s`/`5s` PID cache), fixes `strictKillSwitch` logging & UI copy, adds `pause_kill_switch` (`60s` auto-rearm), and shows a bilingual FA/EN `vpnBlockAlert` recovery banner.

## What's New in v1.2.0

### Seamless Real-Time VPN Switching
- **Deterministic Tunnel Election & `utun_control` PID Attribution:** Replaces arbitrary `net.Interfaces()` ordering and global process-name checks with a 3-tier FIB election (`PrimaryInterface` → active `State:/Network/Service/*/IPv4` → dual `0/1` + `128/1` route owner) paired with 30s-cached `AF_SYSTEM` / `com.apple.net.utun_control` (`sc_unit == N+1`) owner PID attribution. Correctly distinguishes coexisting **Happ**, **OpenVPN Connect**, and **AmneziaVPN** (including `AmneziaVPN-service`).
- **Expanded `SCDynamicStore` Watching & Service-Scoped DNS:** Watches `State:/Network/Global/{IPv4,DNS,Proxies}`, `State:/Network/Service/[^/]+/(IPv4|IPv6|DNS)`, `State:/Network/Interface/utun[0-9]+/(IPv4|IPv6|Link)`, and `Setup:/Network/Service/[^/]+/DNS`. Filters `Setup:/` DNS servers strictly by the active VPN interface so stale DNS from disconnected VPNs never leaks.
- **Orthogonal Epochs (Zero Collateral Drops):** Replaces the single global epoch kill with independent `vpnEpochCtx` / `directEpochCtx` contexts and `RouteClass` (`Direct` / `VPN` / `Proxy`) tagging on TCP flows and UDP NAT entries. Switching VPNs aborts/RSTs **only** dead-VPN TCP/UDP flows—100% of Direct TCP and UDP/QUIC sessions survive untouched.
- **Two-Phase Grace Window & `StateRetrying`:** On VPN drop or switch, enters a fail-closed `6s` transition grace window (`VPNTransitioning=true`) while exempting VPN daemon PIDs so incoming VPNs can resolve & connect without deadlock, guarded by a monotonic `transitionEpoch` against teardown/re-arm races. Extended drops cleanly disarm to `Standby` (with ordered teardown + `FlushSystemDNSCache()`); transient route/interface errors enter `StateRetrying` with bounded exponential backoff (`250ms → 5s`). Optional **`strictKillSwitch`** toggle with one-click **Emergency Disarm**.
- **Verified Proxy-Mode Election:** Strict `TUN > Proxy` precedence. Auto-attaches to a local proxy port only when `State:/Network/Global/Proxies` points to `127.0.0.1:<port>` or a user-configured `customProxyPort` is set—and after a fast SOCKS5/HTTP liveness probe succeeds.

### Resilience for Unstable Iranian Internet
- **Permanent `100.126.0.0/16` Fake-IP (`TTL=5s`):** Steps permanently off `198.19.0.0/16` to eliminate collisions with Happ/sing-box `198.18.0.0/15`, avoiding active `100.64.0.0/10` (Tailscale/CGNAT) at boot. Replaces hardcoded `198.19.0.1` exclusion with the active runtime gateway IP, and sweeps legacy `198.19.0.0/16` routes on startup.
- **Split Direct DNS & Persistent Pooled DoH/DoT:**
  - Domestic `.ir` domains, built-in Iranian service suffixes (including `.com` portals like `digikala.com`, `zarinpal.com`, `aparat.com`, `blubank.com`), and rules set to `dnsMode: localDHCP` resolve via physical `en0` DHCP DNS with targeted sinkhole filtering (`10.10.34.0/24`, `0.0.0.0`, `::`, non-localhost `127.0.0.1` rejected; legitimate RFC 1918 LAN answers allowed).
  - Foreign Direct domains (and `dnsMode: encrypted` rules) use **persistent pooled HTTP/2 DoH & pipelined RFC 7766 DoT** with IP-literal bootstrap, TLS session caching, hedged queries (`350ms` head-start, `2.2s` budget), adaptive half-open breakers (`4` fails, `10s → 60s`), `singleflight` + `15m` RFC 8767 `stale-if-error` (`TTL=5s`), and custom `DoH`/`DoT`/`bootstrapIP` settings—with **zero plaintext `UDP/53` fallback**.
  - Forwards non-`A/AAAA/HTTPS` record types (`TXT`, `SRV`, `MX`, `CNAME`, `PTR`, `CAA`, `SVCB`) instead of returning empty `NOERROR`.
- **Fixed `UTUNMTU = 1280`:** Eliminates post-quantum TLS 1.3 ClientHello and QUIC fragmentation blackholes across double-TUN stacks on Iranian LTE/PPPoE links.
- **`direct-egress` `OP_CANCEL` & `MAX_INFLIGHT = 256`:** Advisory `DR_EGRESS_OP_CANCEL` with monotonic `uint64 req_id`, capability negotiation, and guaranteed `SCM_RIGHTS` FD cleanup on cancel; prevents `EBUSY` slot starvation under bursty packet loss.
- **Happy Eyeballs v2 Direct TCP & Smart FD Recovery:** Staggered parallel Direct TCP dialing (`250ms` stagger, `AAAA` gated on physical IPv6) with real TCP `RST` (`Abort()`) on failure. `raw_darwin.go` invalidates raw FDs on `EBADF`/`ENETDOWN`/`EHOSTUNREACH`/`ENXIO`/`EADDRNOTAVAIL` without tearing down healthy sockets on transient `ENOBUFS`.

### macOS 12–26 Menubar Panel & Lifecycle
- **`KeyableMenubarPanel` (Borderless `.nonactivatingPanel` `NSPanel`):** Replaces `NSPopover` to eliminate focus-stealing and Space jumps. Supports immediate `TextField` typing, `Esc` dismissal via `cancelOperation(_:)` (no TCC prompt), `Cmd+A/C/V/X/Z` via `performKeyEquivalent(with:)`, dynamic downward sizing, and keeps `contentViewController` mounted on close.
- **Standard macOS Polish:** Programmatic `NSApp.mainMenu` (`App`/`Edit`/`Window`), `setFrameAutosaveName("DirectRouteMainWindow")` + `deminiaturize`, Dock-icon-only-when-window-open under `hiddenDock`, unconditional `flock()` single-instance lock with `DistributedNotificationCenter` focus handoff, right-click `NSStatusItem` menu (including **Emergency Disarm**), distinct status glyphs, decoupled panel open (no synchronous `pfctl`), state-driven auto-enable retry, and unconditional `1.5s` quit disarm (with detached `10s` daemon `disable` context, plus opt-in `keepDaemonOnQuit`).

## Performance & Architecture Highlights (v1.1.0+)

- **Targeted Socket Ownership & `EVFILT_PROC` Watcher:** `pbi_start_tvsec`/`usec`-verified `dr_pid_owns_socket` lookups, `kqueue` `EVFILT_PROC` invalidation, rate-limited & cached `isBrowserResetCandidate` (`<= 1 scan / 500ms`, `3s` TTL), and bounded LRU negative caching.
- **4-State Tiered `netcontrol` & Hardened `PF`:** Zero periodic polling in `Standby`; `0 Hz` proxy polling in `Active TUN`; proactive `dr_bypass` reload on `PhyIF` change; singleflight + exponential backoff (`5s → 15s → 60s`) on `HandleDirectEPERM`.
- **Push `AF_UNIX` IPC:** Persistent `subscribe_events` push streaming (CDHash-authenticated once at `accept()`, instant `EOF` disconnect detection, `0.5s → 5s` reconnect backoff).
- **Zero-Extra-Copy Packet Path & GC Tuning:** Single owned copy into gVisor (`buffer.MakeWithData`), pooled 4-byte `utun` headroom and `32 KiB` relay buffers, paused NAT janitor when idle, `debug.SetGCPercent(100)` (`GOMEMLIMIT=160 MiB`).

## Architecture

- **`DirectRoute.app`** (`/Applications/DirectRoute.app`, bundle ID `co.directroute.v3`): Unprivileged SwiftUI + AppKit app (`source/*.swift`). Stores settings in `~/Library/Application Support/DirectRoute3/settings.json` (**schema v4**, migrating `v0.6.0`/`v1`/`v2`/`v3` automatically) and communicates over `/var/run/co.directroute/control.sock` (NDJSON, `1 MiB` max frame).
- **`co.directroute.daemon`** (`/Library/PrivilegedHelperTools/co.directroute.daemon`, Go + gVisor userspace netstack): Managed by `launchd` (`/Library/LaunchDaemons/co.directroute.daemon.plist`). Authenticates IPC clients via `LOCAL_PEERTOKEN` + `csops_audittoken` and build-time pinned 20-byte `main.pinnedAppCDHash`. Configures `utun*` (`MTU 1280`), quadrant capture routes (`0/2..192/2`, `::/2..c000::/2`), permanent `100.126.0.0/16` Fake-IP subnet, ephemeral `SCDynamicStore` DNS, `pf` anchor `dr_bypass`, and startup/legacy orphan cleanup.
- **`direct-egress`** (`/Library/PrivilegedHelperTools/direct-egress`, C11): Spawned under `_directroute_direct`. Opens `IP_BOUND_IF`/`IPV6_BOUND_IF` TCP/UDP/ICMP sockets and passes descriptors back over `SCM_RIGHTS` with `OP_CANCEL` support (`MAX_INFLIGHT = 256`).

## Supported VPNs

- **Happ** (TUN mode with `100.126.0.0/16` collision-free Fake-IP and verified Proxy mode `10808`/`10820`)
- **OpenVPN Connect** (`utun*` and service-scoped `Setup:/` DNS discovery)
- **AmneziaVPN** (`utun*`, `AmneziaVPN-service` exemption, and `pf` kill-switch anchor compatibility)
- **WireGuard**, **IKEv2** (`ipsec*`), and standard `utun*`/`ppp*`/proxy VPNs (`10809`, `7890`)

> [!NOTE]
> If a third-party firewall such as Little Snitch is active, allow `direct-egress` and `co.directroute.daemon` when prompted (guided in the app's Compatibility section).

## Installation & macOS 15–26 Gatekeeper Note

DirectRoute requires administrator privileges **once during installation** via `DirectRoute-1.2.1.pkg`. Upgrading from `v1.0.x`/`v1.1.0`/`v1.2.0` gracefully disarms the running daemon in `preinstall` before replacing binaries.

1. Verify the SHA-256 checksum of `DirectRoute-1.2.1.pkg`:
   ```text
   cb360074f4350104603407ca0c569add9ad2823b6bbf16ec2524f322a2fa02ff
   ```
2. Because binaries are ad-hoc signed (`codesign --sign - --options runtime`) and the `.pkg` is not Apple-notarized, Gatekeeper on **macOS 15–26** may block double-clicking a downloaded `.pkg`. Install from Terminal after clearing quarantine (or use **System Settings → Privacy & Security → Open Anyway**):
   ```sh
   xattr -d com.apple.quarantine DirectRoute-1.2.1.pkg
   sudo installer -pkg DirectRoute-1.2.1.pkg -target /
   open /Applications/DirectRoute.app
   ```
3. To remove DirectRoute completely, use the in-app **Uninstall** button or run `./Uninstall.command`.

## Build & Verification

- **Build `.pkg` (Intel macOS 12+):**
  ```sh
  ./build-pkg.sh
  ```
- **Run Automated Build, Race, Swift Model & Package Checks:**
  ```sh
  ./tests/run_all.sh
  ```
- **Run Live Multi-VPN `tcpdump` & Crash-Recovery Suite (Requires `sudo`):**
  ```sh
  sudo ./tests/verify_live_leaks.sh --modes "happ-tun happ-proxy openvpn amnezia"
  ```

> [!IMPORTANT]
> **Verification boundary:** Automated shell lint, Go `-p 2 -race` tests across all 9 testable packages (including `Hook B1`/`B2`, edge-triggered FSM `AF_ROUTE` storm immunity, Watchdog/`pause_kill_switch`, `OP_CANCEL` FD-leak stress, multi-`utun` election, orthogonal epoch cancellation, `StateRetrying`, `ENOBUFS`, Split Direct DNS, and legacy `198.19.0.0/16` orphan sweep), Swift model/migration & T-05 `VPNConfigDiscoveryTests` (`v1/v2/v3 → v4`), and `DirectRoute-1.2.1.pkg` `CDHash` (`d0fc1153852faac426172215dffe5443e12d4314`)/signature/`otool -L`/`plutil` checks pass in `./tests/run_all.sh`. Full packet-capture (`sudo`/`tcpdump`) tests in `tests/verify_live_leaks.sh` require interactive root execution on the target host alongside active VPN connections.
