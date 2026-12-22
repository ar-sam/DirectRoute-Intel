# DirectRoute 1.1.0 for Intel macOS 12+

[فارسی](README-fa.md) · [Technical Audit (FA)](AUDIT-fa.md) · [Releases](https://github.com/ar-sam/DirectRoute-Intel/releases/latest)

DirectRoute is a native Intel macOS (`x86_64`, macOS 12.0+) split-tunneling utility built so selected websites and services (such as Iranian banking portals, government services, and local platforms) bypass your VPN directly over your physical connection, while all other TCP, UDP, DNS, QUIC, and WebRTC traffic remains protected inside your active VPN.

## Performance & Architecture Highlights (v1.1.0)

- **Targeted Socket Ownership & `EVFILT_PROC` Watcher:** Replaced hot-path full-system `ScanSockets()` loops with `pbi_start_tvsec`/`usec`-verified `dr_pid_owns_socket` lookups, `kqueue` `EVFILT_PROC` (`NOTE_EXIT | NOTE_FORK | NOTE_EXEC`) invalidation, epoch-keyed NAT caching (`nat.Get` before PID lookup), and bounded LRU negative caching (evicted on `SYN`/`RST`) for browser-reset candidates.
- **4-State Tiered `netcontrol` & Hardened `PF`:** Zero periodic `pfctl`/proxy polling in `Standby`; `0 Hz` proxy polling in `Active TUN` (`TUN > Proxy` precedence); `-s Anchors` skipped whenever `PF` is disabled; singleflight + exponential backoff (`5s → 15s → 60s`) on `HandleDirectEPERM` with cache invalidation and `PhyIFName` re-sync; `+2s` one-shot TUN-up re-check; single-pass `dr_list_processes()` and debounced transitions.
- **Push `AF_UNIX` IPC & Lazy `DirectRoute.app`:** Replaced 4.0s timer polling and background `get_logs` polling with persistent `subscribe_events` push streaming (CDHash-authenticated once at `accept()`, instant `EOF` disconnect detection, capped exponential backoff `0.5s → 5s`, DNS poison notices pushed inside `DaemonStatus`). Releases `MainWindowView`/`PopoverView` trees on close while preserving tab/filter state in `Store`, caches menu-bar `NSImage`, precompiles discovery regexes, and runs `NetworkDiscovery` only on `NWPathMonitor` changes (`500ms` debounce) or UI open.
- **Zero-Extra-Copy Packet Path & GC Tuning:** Single owned copy into gVisor (`buffer.MakeWithData`), pooled 4-byte `utun` headroom and `32 KiB` relay buffers, paused NAT janitor when idle, NODATA log deduplication, and `debug.SetGCPercent(100)` (`GOMEMLIMIT=160 MiB`).

## Key Capabilities (v1.0.2)

- **Smart Domain & URL Matching (Default `domain` Rule):** Pasting a bare domain (`myip.com`) or full URL (`https://www.example.com/path?x=1`) defaults to matching both the apex domain and all subdomains (`example.com` + `*.example.com`). Explicit `=host` (or *Exact host only*), `*.subdomain`, `IP`, `CIDR`, and `block` / `vpn` overrides remain supported with strict precedence (`block` > `exact` > `domain`/`wildcard` > `ip`/`cidr` > default `vpn` or `block`).
- **Order-Independent Operation & Collision-Free Fake-IP:** Start your VPN first and then DirectRoute—or enable DirectRoute first (`ArmedWaitingForVPN` standby) and connect your VPN later. An event-driven `PF_ROUTE` + `SCDynamicStore` watcher settles new tunnels cleanly before arming, excludes DirectRoute's own `utun*` Fake-IP routes from collision checks so the Fake-IP subnet stays rock-solid, and flushes capture routes immediately on VPN drop.
- **Zero-Disruption Isolation for Unrelated Apps:**
  - Pre-existing OS `-ifscope` routes (`configd`) are preserved on enable and disable.
  - Active VPN/proxy daemon PIDs (`Tunnel`, `OpenVPN Connect`, `openvpn`, `ovpnagent`, `ovpnhelper`, `amneziawg-go`, `wireguard-go`, `xray`, `sing-box`, `clash`, `mihomo`, `racoon`, `nesessionmanager`) are exempt in both TUN and Proxy modes.
  - Unrelated established connections (`AntiGravity`, `SSH`, terminals, downloads, and VPN outer tunnels) pass through unmodified via Darwin `SOCK_RAW` (`IP_HDRINCL` + `IP_BOUND_IF`)—never reset.
  - Pre-existing browser HTTP/HTTPS & HTTP/3 QUIC sessions (`Chrome`, `Safari`, `WebKit`/`com.apple.WebKi`, `Firefox`, `Brave`, `Arc`, `Edge`, `Opera`) bound to the VPN tunnel on ports `80`/`443` are reset cleanly (`TCP RST` / `ICMPv4 Port Unreachable`) alongside live rule-change flow eviction and DNS cache flushing, so open tabs switch immediately without restarting the browser.
- **Unified Fake-IP, Fast DNS & Strict Anti-Poisoning:**
  - Both `direct` and `vpn` lookups receive collision-avoiding `Fake-IP` (`TTL=1s`) responses while suppressing `AAAA` (when physical IPv6 is absent) and `HTTPS` (Type 65) `ech` negotiation so TLS ECH cannot force Direct sites back through the VPN.
  - Direct upstream resolution uses a hedged DoH/DoT circuit breaker (`200ms` head-start, `120s` cooldown when blocked) with physical `UDP/53` fallback and an internal `A` cache (`30s–300s`).
  - Sinkholed/bogon ISP DNS answers (e.g., `10.10.34.x`, RFC 1918, `100.64.0.0/10`) are rejected (`ErrDNSSinkholed`), never cached, and surfaced in the UI without silently falling back to the VPN.
- **Resilient VPN Egress, OpenVPN DNS Discovery & Happy Eyeballs v2 (v1.0.2):**
  - Discovers VPN DNS pushed into macOS `Setup:/Network/Service/*/DNS` (such as OpenVPN Connect `MacDNSAction`) in addition to per-interface `State:/.../DNS`.
  - VPN-side resolution runs concurrently across resolvers with TTL/stale caching, singleflight deduplication, UDP retry + `TCP/53` fallback, and multi-resolver A-record merging so edge PoPs (e.g., `oauth2.googleapis.com`, `chatgpt.com`, `antigravity.google`) yield diverse candidate IPs.
  - Outbound VPN TCP dialing uses Happy Eyeballs v2 staggered parallel racing (`250ms` across distinct IPs, or `900ms` fresh-socket retries on single-IP targets), while Fake-IP TCP flows defer gVisor's 3-way handshake until upstream connects so failures fail cleanly at `SYN` rather than resetting active TLS handshakes.
- **Startup, Login & Safe Quit Controls:**
  - **Launch at Login:** Optional per-user `~/Library/LaunchAgents/co.directroute.ui.plist` (`--launched-at-login` starts quietly in the menu bar, compatible with macOS 12–26 and ad-hoc signing).
  - **Auto-Enable on Launch:** Independent toggle to automatically arm DirectRoute on app launch/login (waiting cleanly for a VPN if none is active yet).
  - **Safe Quit:** Quitting `DirectRoute.app` automatically disarms splitting (`<= 2s` bounded teardown) so no background routing stays active without the menu bar icon.

## Architecture (v1.0.0)

DirectRoute v1.0.0 replaces the legacy v0.6.0 PAC/SOCKS5 gateway (`engine.c`) with a three-part privilege-separated design:

- **`DirectRoute.app`** (`/Applications/DirectRoute.app`, bundle ID `co.directroute.v3`): Unprivileged SwiftUI + AppKit app (`source/*.swift`). Stores settings in `~/Library/Application Support/DirectRoute3/settings.json` (schema v3, automatically migrating v0.6.0/v1/v2 rules) and communicates over `/var/run/co.directroute/control.sock` (NDJSON, `1 MiB` max frame). Includes an in-process `EgressVerifier` and bilingual RTL/LTR UI.
- **`co.directroute.daemon`** (`/Library/PrivilegedHelperTools/co.directroute.daemon`, Go + gVisor userspace netstack): Managed by `launchd` (`/Library/LaunchDaemons/co.directroute.daemon.plist`). Authenticates IPC clients via `LOCAL_PEERTOKEN` + `csops_audittoken` (`CS_VALID | CS_RUNTIME`, `!CS_DEBUGGED`, EUID `0` or active console UID, and build-time pinned 20-byte `main.pinnedAppCDHash`, failing closed if unpinned). Configures a `utun*` interface (`MTU 1400`), quadrant capture routes (`0/2..192/2`, `::/2..c000::/2`), a non-colliding Fake-IP `/16` subnet, ephemeral `SCDynamicStore` DNS, `pf` anchor `dr_bypass` coordination on verified `pf` `EPERM`, and startup orphan cleanup (`StartupOrphanSweep` / `--cleanup`).
- **`direct-egress`** (`/Library/PrivilegedHelperTools/direct-egress`, C11): Spawned under the unprivileged `_directroute_direct` system user created during installation. Opens physical-interface-bound (`IP_BOUND_IF` / `IPV6_BOUND_IF`) TCP/UDP/ICMP sockets and passes descriptors back over `SCM_RIGHTS`.

## Supported VPNs

- **Happ** (TUN Fake-IP `198.18.0.0/15` collision avoidance and Proxy mode `10808`/`10820`)
- **OpenVPN Connect** (`utun*`)
- **AmneziaVPN** (`utun*` and `pf` kill-switch anchor compatibility)
- **WireGuard**, **IKEv2** (`ipsec*`), and standard `utun*`/`ppp*`/proxy VPNs (`10809`, `7890`)

> [!NOTE]
> If a third-party firewall such as Little Snitch is active, allow `direct-egress` and `co.directroute.daemon` when prompted (guided in the app's Compatibility section).

## Installation & macOS 15–26 Gatekeeper Note

DirectRoute requires administrator privileges **once during installation** via `DirectRoute-1.0.1.pkg`. Daily toggling, rule edits, login startup, and VPN switches require no password prompt.

1. Verify the SHA-256 checksum of `DirectRoute-1.0.1.pkg`:
   ```text
   b72685a7827371af2c7cb2fe944efd0f9d5b7defd974747e86e337a464c8469c
   ```
2. Because binaries are ad-hoc signed (`codesign --sign - --options runtime`) and the `.pkg` is not Apple-notarized, Gatekeeper on **macOS 15–26** may block double-clicking a downloaded `.pkg`. Install from Terminal after clearing quarantine (or use **System Settings → Privacy & Security → Open Anyway**):
   ```sh
   xattr -d com.apple.quarantine DirectRoute-1.0.1.pkg
   sudo installer -pkg DirectRoute-1.0.1.pkg -target /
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
> **Verification boundary:** Automated shell lint, Go `-race` tests across all 9 testable packages, Swift model/migration tests (`tests/test_swift_models.swift`), and `.pkg` `CDHash`/signature/`otool -L`/`plutil` verification (`tests/test_pkg_verify.py`) pass in `./tests/run_all.sh`, and live non-root OpenVPN Connect split-egress, DNS stability, DoH block, and AntiGravity isolation probes passed on `macOS 26.7.1 x86_64`. Full packet-capture (`sudo`/`tcpdump`) tests in `tests/verify_live_leaks.sh` require interactive root execution on the target host alongside active VPN connections.
