# DirectRoute 1.5.2 for Intel macOS 12+

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

[فارسی](README-fa.md) · [Technical Audit (FA)](AUDIT-fa.md) · [Releases](https://github.com/ar-sam/DirectRoute-Intel/releases/latest) · [License](LICENSE)

DirectRoute is a native Intel macOS (`x86_64`, macOS 12.0+) split-tunneling utility built so selected websites, services, and applications (such as Iranian banking portals, government services, and local platforms) bypass your VPN directly over your physical connection, while all other TCP, UDP, DNS, QUIC, and WebRTC traffic remains protected inside your active VPN.

## What's New in v1.5.2 (Hardened `ReconnectPause`, Question-Section UDP Checks & Empty-Host Fix)

- **Closed `ReconnectPause` Plaintext DNS Leak for Unlisted Domains (`dns/dns.go`):** `handleReconnectPausePassThrough` now forces `policy.DNSModeEncrypted` for unlisted domains, `s.policy == nil`, and explicit `ActionVPN`/`ActionBlock` rules (failing closed with `SERVFAIL` when DoH/DoT is unavailable during regional outages). `allowPhysicalDHCPFallback` now requires explicit `policy.ActionDirect` whenever a policy snapshot is attached (default-deny).
- **Strict `queryUDP` Validation & Bogon Additions (`dns/dns.go`):** `queryUDP` verifies the echoed Question section (case-insensitive normalized QNAME, QTYPE, QCLASS) in addition to TXID and source IP; `matchesExpectedAddr` now fails closed on `nil`, invalid, non-`*net.UDPAddr`, and typed-nil addresses. Added `192.0.0.0/24`, `100::/64`, and `2001:db8::/32` to the bogon filter and removed the duplicate `[WARN]` prefix in `warnFallbackUsed`.
- **Clean Unmapped Fake-IP Handling (`router/stack.go`):** Returns `unmapped fake-ip (no domain/SNI)` without calling `resolveVPNAs` or emitting empty-host `vpn dns resolve failed for :` warnings during `utun` re-arming.

## What's New in v1.5.1 (Iran Outage Direct DNS Resilience & Happ `198.19/16` Disjointness)

- **Strict-Filtered Physical DHCP Fallback for `ActionDirect` + `dnsMode: "auto"` (`dns/dns.go`):** When international DoH/DoT (`853`/`443`) is blackholed during ISP/regional outages (or both encrypted breakers are open), `ActionDirect` rules with `dnsMode: "auto"` now fall back to physical `en0` DHCP UDP/53 (`1500ms` bounded budget) with strict `IsSinkholedOrBogonIP` filtering (`ip.Unmap()`, mixed-answer taint-all rejection across `10.10.34.0/24`, RFC 1918, `100.64.0.0/10`, `198.18.0.0/15`, TEST-NETs, and non-global IPv6), TXID + source-IP verification in `queryUDP`, `[5s, 60s]` TTL clamping, cache provenance (`fallback bool`, never overwriting unexpired encrypted answers, flushed on breaker recovery), and rate-limited `[WARN]` logging (`1/60s`). Strictly **never** falls back on `dnsMode: "encrypted"`, `ActionVPN`, `ActionBlock`, `ErrDNSSinkholed`, or authentic encrypted `NXDOMAIN`/`NOERROR`/`NODATA`.
- **Disjoint Fake-IP Pool Guard vs Happ (`router/stack.go`):** Updated `isCandidateFakePoolVPNRange` to unconditionally exclude `r.pool.Prefix()` and `r.gracePools[i].Prefix()` so evicted/post-restart DirectRoute fallback Fake-IPs in `198.19.0.0/16` are never misclassified as Happ `198.18.0.0/15` Fake-IPs.

## What's New in v1.5.0 (PF-Only Fail-Closed, Local DNS Gatekeeper & Reconnect Anti-Lockout)

- **PF-Only Fail-Closed & Physical-Plane Decoupling (`netcontrol/pf.go`, `netcontrol/manager.go`):** Eliminates `/2` IPv4/IPv6 capture route lockouts during VPN drop/reconnect by restoring the native physical default route in Fail-Closed while holding an atomic `co.directroute/policy` PF child anchor under a delimited `# BEGIN/END co.directroute` anchor in `/etc/pf.conf` (no `load anchor` file path). Persistent `pfctl -E` reference token is guarded by `flock(2)` and released via `-X` only on explicit Disable/Uninstall (never `pfctl -d`). `Shutdown` cleans all 4 PF tables, `co.directroute/policy`, and legacy `dr_bypass`.
- **Scoped 60s `ReconnectPause` & Sleep/Wake Wall-Clock Expiry (`manager.go`, `pf.go`):** Replaces full Standby teardown on `pause_kill_switch` with `PolicyModeReconnectPause` (keeping PF anchor and token active, placing `<vpn_bypass_ips>`/`<vpn_bypass_cdn>` strictly above `dr_reconnect_pause`, auto-cancelling instantly on VPN UP). Aborts before flushing capture routes if `ApplyPolicy(reconnect_pause)` fails, enforces monotonic-stripped wall-clock deadlines across macOS sleep/wake, ignores stale timer epochs, and kills pause states via `pfctl -k label -k dr_reconnect_pause` on exit.
- **L7 Local DNS Gatekeeper & Bypass Hardening (`dns/vpn_bypass.go`, `dns/dns.go`, `router/stack.go`):** Blocks outbound UDP/TCP `53`/`853` in PF (`dr_dns_block` scoped to physical interfaces in `Armed` and `! lo0` in `FailClosed` so stale `utun` interfaces never leak DNS). Synchronously populates `<vpn_bypass_ips>` / shared-CDN-quarantined `<vpn_bypass_cdn>` / pinned `<vpn_bypass_pinned>` before returning allowlisted DNS replies, clamps TTLs (`5..15s` Fail-Closed, `1..5s` ReconnectPause), rejects bogon/RFC1918/`10.10.34.0/24`/`FakeDNSIP`, drops non-initial IPv4 fragments in `FailClosedDropNonDNS`, and adds a stateful `BypassDoHBreaker` (`60s -> 300s -> 900s`).
- **Root-Validated Bypass Cache, Advisory Stall Detection & Egress Hardening (`cmd/directrouted/main.go`, `darwin/shim.c`, `egress/client.go`, `source/`):** Persists UI-scanned VPN bypass domains atomically to `/Library/Application Support/DirectRoute3/discovered_bypass.json` (`0600` inside `0700`), replaces synthetic tunnel-kill probes with passive 64-bit `NET_RT_IFLIST2` TX/RX stall badges (`VPN Stalled`), pins active TUN outer peer `/32` routes via `DiscoverTUNOuterPeerIPs`, syncs `CustomDoHBootstrapIP` into `<doh_pinned_ips>`, and fails closed in `egress/client.go` if `_directroute_direct` lookup fails or resolves to UID/GID `0` (dropping supplementary groups).

## What's New in v1.4.1 (Hotfix: `SIGILL` Crash on Non-Octet-Aligned CIDRs)

- **Fixes immediate `SIGILL` crash on Turn On (`RuleCompiler.swift`):** Replaced `UInt8(0xFF << (8 - remBits))` (which shifted on `Int` and trapped with `Not enough bits to represent the passed value` on any CIDR whose prefix length is not a multiple of 8, such as `172.16.0.0/12`, `/20`, `/25`, `/31`, `/60`, `/65`, or `/127`) with `let mask: UInt8 = 0xFF << (8 - remBits)` in both `ParsedIPPrefix.contains` and `maskBytes`. Added `testNonOctetAlignedCIDRs()` covering IPv4/IPv6 non-octet masks and overlap/non-overlap conflict checks. Supersedes `v1.4.0`.

## What's New in v1.4.0 (Dependency Discovery, Schema v6 Graph, 2048 Rules & `strictUnlisted` Outage Fix)

- **Hybrid Two-Stage Dependency Discovery (`StaticScanner.swift`, `egress/probe.go`, `capture/session.go`, `DiscoveryReviewSheet.swift`):**
  - **Stage 1 (Static Subresource Pre-Scan):** Extracts runtime resource domains (`script`, `link`, `img`, `source`, `video`, `audio`, `iframe`, `object`, inline `style`, CSS `@import`/`url(...)`) via system `/usr/lib/libxml2.2.dylib` (`HTML_PARSE_NONET`) and a pure-Swift O(N) CSS lexer — ignoring `<a href>` and `form[action]` to prevent social-media/navigation leaks. Defaults to the active route with streaming byte caps (`session.bytes(for:)`, explicit `task.cancel()`, `timeoutIntervalForResource`); offers an explicit, ISP-leak-warned **Probe via Direct connection** RPC (`probe_direct_url` / `probe_direct_same_host_css`) with pinned-IP dialing, full SSRF deny-list (incl. `100.64.0.0/10`, `::ffff:0:0/96`, `64:ff9b::/96`), `Content-Type` allowlist, pre/post-decompression caps (`2 MiB` raw, `384 KiB` HTML, `128 KiB` CSS), UTF-8/NUL sanitization, `768 KiB` JSON budget, `zlib` deflate, and Standby direct DNS fallback.
  - **Stage 2 (Live Passive Flow Capture):** Dedicated `start_capture` / `poll_capture` / `stop_capture` RPCs (`60s` default window, `15–120s`, `5–8s` baseline subtraction, `512`-domain bounded aggregator, ECH/DoH blind-spot warnings, `session_id` validation, `1s` watchdog). Optional RAM-only `tempApexDirect` overlay with monotonic CAS clear token — strictly evaluated after Tiers 1–5 so it never preempts `ActionBlock` or explicit `ActionVPN` rules. Separates the `strictKillSwitch` preference from an actively engaged kill-switch so passive capture keeps working when VPN is healthy.
- **Schema v6 Parent/Child Rule Graph & Offline Upgrade (`Models.swift`, `RuleGraphValidator.swift`, `RuleCompiler.swift`, `OfflineRuleAuditor.swift`, `BatchScanner.swift`):** Atomic `v5 -> v6` migration preserving `settings.v5.backup.json` (`fsync` + rename), many-to-many acyclic parent/child tracking compiled flat for the daemon, `sourceURL` sanitized to `scheme://host/path`, `PSLResolver` (+ Iranian private suffixes like `arvanstorage.ir`), 5-tier `DomainClassifier` (separating `rtlcdn.com` dedicated sister assets from multi-tenant shared CDNs), zero-network `OfflineRuleAuditor` (risk flags restricted to `.direct` rules), and active-route `BatchScanner` with 3-way diff keeping unseen dependencies.
- **2048-Rule O(L) Policy Engine & Stripped `WireRule` IPC (`policy.go`, `ipc/`, `DaemonClient.swift`):** Raises profile cap `512 -> 2048`, replaces linear scans with lock-free `atomic.Pointer` reverse-label suffix maps and prefix-len CIDR maps (`456.7 ns/op`, `0 allocs/op` at `N=2048`), ships stripped `WireRule` payloads (`<= 626.1 KiB` worst-case under `1 MiB`), caps `PopulateResetTargets` deterministically to `64` domains, and adds a dedicated `.userInteractive` `controlQueue` so `disable`/`disarmForQuit`/`pauseKillSwitch` and `strictUnlisted=false` recovery never block behind hung probes.
- **`strictUnlisted` Outage Fix & Data-Plane Hardening (`MainWindowView.swift`, `PopoverView.swift`, `Store.swift`, `stack.go`, `dns.go`):**
  - Relabels the mislabeled `strictUnlisted` toggle honestly as **allowlist-only mode** (blocks ALL unlisted traffic even while VPN is connected — use `Strict Kill-Switch` for VPN-drop protection), adds a confirmation alert when `0` Force-VPN rules exist, displays a loud red banner with 1-click **Turn Off** across Overview/Destinations/Popover (dispatched via `controlQueue` bypassing `busy` with honest ACK verification), and logs rate-limited `[WARN]` on `ActionBlock` drops.
  - Fixes eager `defer releaseFake()` double-release, moves deferred TCP and `QUICAcc` completion dials off `utunReadLoop`, detaches singleflight DNS contexts, caps `aCache` at `2048`, sanitizes `TypeSVCB` (64), verifies UDP DNS TXIDs, fragments `pumpSOCKS5UDPReplies`, degrades `ActionVPN` Real-IP to `ErrUseFakeIPFallback` on explicit `ActionDirect` CIDR collisions, and moves `pfctl` sync outside `DaemonApp.mu`.

## What's New in v1.3.2 (Browser-Agnostic Real-IP for VPN, RFC 791 UDP/QUIC Fragmentation & Observability)

- **Browser-Agnostic `ActionVPN` Real-IP DNS Mode (`dns.go`, `main.go`, `ipc/`):** Defaults `vpnDNSMode` to `"realIP"` so default/unlisted public sites (e.g., `chatgpt.com`, `web-sandbox.oaiusercontent.com`) resolve to their real public IPs over `VPNDNS` instead of `100.126.0.0/16` Fake-IPs — eliminating Chromium Local Network Access (LNA) blocks on sandboxed/opaque iframes across Chrome, Safari, Firefox, and Electron without any browser Enterprise policy. Keeps `ActionDirect` on `100.126.0.0/16` Fake-IP for zero shared-CDN collisions, enforces a strict safety filter rejecting Fake-IP/loopback/unspecified/link-local/RFC1918/explicit-`ActionDirect` answers, caps client TTL at `30s` (`15s` with no stale fallback for Happ `198.18.0.0/15`), fails closed with `SERVFAIL` on TUN outage, auto-degrades Proxy-mode VPNs cleanly via `ErrUseFakeIPFallback`, and bounds `vpnDNSCache` at `2048` entries (`GOMEMLIMIT=160MiB`). Reversible anytime via IPC `vpnDNSMode: "fakeIP"`.
- **`TypeHTTPS` (65) Sanitization & `SetForwardFunc` Wiring (`dns.go`, `stack.go`, `main.go`):** Forwards non-`A` queries for `ActionVPN` over `IP_BOUND_IF(vpnIfIdx)` (`ForwardVPNWireQuery`, UDP + TCP/53 fallback, `2200ms` timeout). Extends `StripHTTPSSvcParams` to strip `ipv4hint` (key 4), `ech` (key 5), and `ipv6hint` (key 6 when `!hasVPNIPv6`) while preserving `alpn="h3,h2"` for zero-RTT HTTP/3. Keeps `TypeHTTPS` as `NODATA` for `ActionDirect` and `TypeAAAA` as `NODATA` when `!hasVPNIPv6`.
- **Dynamic `effectiveUTUNMTU` & RFC 791 IPv4 UDP Fragmentation (`icmp.go`, `stack.go`, `main.go`):** Adds `BuildIPv4UDPReplyFragments` with strict 8-byte aligned offsets, atomic non-zero IPv4 fragment IDs, single up-front UDP checksum, and per-fragment IPv4 header checksums. Computes live `effectiveUTUNMTU` from `en0`/`vpnIF` clamped to `[1280, 1500]` and routes `pumpUDPReplies` through fragmenting output so HTTP/3 (QUIC) responses never blackhole over `utun`.
- **UDP/UTUN Observability & Silent-Drop Elimination (`stack.go`, `nat.go`):** Captures `utunFile.Write` errors instead of discarding them, adds atomic counters (`utunWriteErrTotal`, `utunWriteEMSGSIZE`, `utunWriteENOBUFS`, `udpDialSemDrops`, `udpPendingPktDrops`, `udpNATFullDrops`) + `TelemetrySnapshot()`, adds 5s rate-limited `[WARN]` logging, raises `maxConcurrentUDPDials` (`32 → 64`) and `maxPendingUDPPackets` (`8 → 16`) without sending ICMP Port Unreachable on transient contention, and adds a bounded `vpnRealIPDomains` LRU (`1024`, `10m`) for hot-reload `EvictChangedFlows`.

## What's New in v1.3.1 (Zero-Lockout Self-Healing & Per-App Exclusions)

- **Live-RIB `-ifscope` Self-Healing & Deadlock Fix (`routes.go`):** Removes stale interface-name cache short-circuits in `EnsureIfScopeRoutesWithIP`, verifying the live kernel RIB on every arm/reconcile so destroyed/recreated same-name VPN tunnels (e.g. OpenVPN Connect `utun17` with a new `ifIndex`) immediately regain `default -interface <vpnIF> -ifscope <vpnIF>`. Gates VPN `-ifscope` installation on IPv4 assignment, never claims ownership on `EEXIST`, fixes the `logWarn()` self-deadlock under `rm.mu`, rolls back partial IPv4 capture routes on IPv6 failure, and brings `utun8` down in `FlushAll()`.
- **Exact Packet-Tunnel `.appex` Classifier & `utun` Owner Cache (`proc.go`, `discover.go`, `shim.c`):** Eliminates the wildcard `.appex` over-match (which falsely exempted ~67 unrelated macOS extensions such as `WallpaperAerialsExtension`) and blind `neagent`/`nesessionmanager` exemptions. Verifies `NSExtensionPointIdentifier == com.apple.networkextension.packet-tunnel` from `Contents/Info.plist`, remembers sticky `utun` owner paths across drops, keys `GetUTUNOwnerPIDForIndex` by `(ifName, ifIndex)` (`10s` positive / `500ms` negative TTL with liveness check), and reads OpenVPN Connect pushed DNS via `OpenVPNConnectOrig*` Setup keys and `State:/Network/Global/DNS` (with anti-ISP-leak filtering).
- **Active Tunnel Health Probe & Fail-Closed Auto-Recovery (`health.go`, `manager.go`):** Detects zombie/stalled VPN tunnels over `IP_BOUND_IF(vpnIfIdx)` with single-flight `probeInFlight` protection, `ifi_ibytes` RX-progress suppression, parallel DNS (`1000ms`, TXID-checked) + TCP/443 fallback, 30s-cooled self-heal, `vpnDegraded` fail-closed state without split-brain (surfaced as a bilingual UI alert/icon), fast recovery probing (`2s → 10s`), cosmetic `ActiveVPN.Kind` flip immunity, and fail-closed safety re-check (`2s → 5s`).
- **Autonomous Daemon-Side VPN Bypass Discovery (`safe_user_fs.go`, `vpn_discovery.go`):** Safely reads console-user VPN configs (`OpenVPN Connect`, `WireGuard`, `AmneziaVPN`, `AmneziaVPN.ORG`, `Happ/profiles`, `Clash Verge Rev`, `sing-box`, `xray`) via hop-by-hop `openat(..., O_NOFOLLOW | O_DIRECTORY)` without `seteuid`. Extracts **transport dial endpoints only** (never TLS `sni`/`host` or `dns`/`direct`/`block` outbounds), rejects CDN/DoH bootstrap IPs, and keeps autonomous endpoints separate from UI overrides.
- **Total `Disable()`, Non-Blocking UDP & Fast Client Recovery (`stack.go`, `main.go`, `DaemonClient.swift`, `App.swift`):** Moves UDP DNS/dial off `utunReadLoop` behind a bounded semaphore (`32`) with epoch-bound contexts and `PendingPkts` ordering; preserves `DeadVPNIP` so stale Chrome HTTP/2 and Antigravity gRPC/WebChannel flows receive immediate TCP `RST` during `fail-closed`; executes strict ordered `Disable()` teardown (`ClearEphemeralDNS` + DNS flush → zeroed `Snapshot` → bounded `FlushAll` → `onDisarm()` closing `rtr`/`utunFile`/`dnsSrv`); bumps quit disarm timeout to `5.0s` (`5.5s` cap).
- **Per-App Exclusions & DNS Precedence (v1.3.0+):** Schema **v5** per-app Direct routing (`AppTracker`, `MatchSocketBatch`, `AppDiscovery.swift`, `excludedApps: []` sync fix, `relinkExcludedApp` duplicate check, filtered `NSWorkspace` launch/terminate hints). Enforces Decision 1 precedence (`ActionBlock` → `NXDOMAIN`, explicit `ActionVPN` → Fake-IP) before `directRealIP` on **both UDP/53 and TCP/53** (`serveTCPDNSConnForFlow`).
- **Log Rotation & IPC Concurrency Hardening:** Serializes `ApplyRuntimeOptions`/`Enable`/`ApplyRules` excluded-app handoff via `rpcMu` + monotonic sequence counters; validates custom encrypted upstreams before mutating state; adds symlink-safe PID file (`/var/run/co.directroute/directrouted.pid`), `SIGHUP` stderr reopen (`O_NOFOLLOW|O_CLOEXEC` + `Dup2`), and `/etc/newsyslog.d/co.directroute.conf` (`5120 KB × 5`, `JB`, `SIGHUP`); hardens `dr_realpath_nofollow` with `O_NONBLOCK` + `F_GETPATH`.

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

- **`DirectRoute.app`** (`/Applications/DirectRoute.app`, bundle ID `co.directroute.v3`): Unprivileged SwiftUI + AppKit app (`source/*.swift`). Stores settings in `~/Library/Application Support/DirectRoute3/settings.json` (**schema v5**, migrating `v0.6.0`/`v1`/`v2`/`v3`/`v4` automatically) and communicates over `/var/run/co.directroute/control.sock` (NDJSON, `1 MiB` max frame).
- **`co.directroute.daemon`** (`/Library/PrivilegedHelperTools/co.directroute.daemon`, Go + gVisor userspace netstack): Managed by `launchd` (`/Library/LaunchDaemons/co.directroute.daemon.plist`). Authenticates IPC clients via `LOCAL_PEERTOKEN` + `csops_audittoken` and build-time pinned 20-byte `main.pinnedAppCDHash`. Configures `utun*` (`MTU 1280`), quadrant capture routes (`0/2..192/2`, `::/2..c000::/2`), permanent `100.126.0.0/16` Fake-IP subnet, ephemeral `SCDynamicStore` DNS, atomic PF anchor `co.directroute/policy` (cleaning legacy `dr_bypass`), and startup/legacy orphan cleanup.
- **`direct-egress`** (`/Library/PrivilegedHelperTools/direct-egress`, C11): Spawned under `_directroute_direct`. Opens `IP_BOUND_IF`/`IPV6_BOUND_IF` TCP/UDP/ICMP sockets and passes descriptors back over `SCM_RIGHTS` with `OP_CANCEL` support (`MAX_INFLIGHT = 256`).

## Supported VPNs

- **Happ** (TUN mode with `100.126.0.0/16` collision-free Fake-IP and verified Proxy mode `10808`/`10820`)
- **OpenVPN Connect** (`utun*` and service-scoped `Setup:/` DNS discovery)
- **AmneziaVPN** (`utun*`, `AmneziaVPN-service` exemption, and `pf` kill-switch anchor compatibility)
- **WireGuard**, **IKEv2** (`ipsec*`), and standard `utun*`/`ppp*`/proxy VPNs (`10809`, `7890`)

> [!NOTE]
> If a third-party firewall such as Little Snitch is active, allow `direct-egress` and `co.directroute.daemon` when prompted (guided in the app's Compatibility section).

## Installation & macOS 15–26 Gatekeeper Note

DirectRoute requires administrator privileges **once during installation** via `DirectRoute-1.5.2.pkg`. Upgrading from `v1.0.x`/`v1.1.0`/`v1.2.x`/`v1.3.x`/`v1.4.x`/`v1.5.x` gracefully unloads the running daemon in `preinstall` before replacing binaries.

1. Verify the SHA-256 checksum of `DirectRoute-1.5.2.pkg`:

   ```text
   2926d85cfdf33b43c49bc6b5f0fa4edaa99294fc1eb4a9cb7c37f7c388943aa7
   ```

2. Because binaries are ad-hoc signed (`codesign --sign - --options runtime`) and the `.pkg` is not Apple-notarized, Gatekeeper on **macOS 15–26** may block double-clicking a downloaded `.pkg`. Install from Terminal after clearing quarantine (or use **System Settings → Privacy & Security → Open Anyway**):

   ```sh
   xattr -d com.apple.quarantine DirectRoute-1.5.2.pkg
   sudo installer -pkg DirectRoute-1.5.2.pkg -target /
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
> **Verification boundary:** Automated shell lint (`6/6`), `agy_inspector.py --fast` (`155.5ms`), `jscpd` (`3.62%` across `dns.go`/`stack.go`), `rumdl`, `agy-pub-audit --mode=release` (`0` errors), Go `-p 2 -parallel 2 -race -count=1` tests across all 10 testable packages (including `v1.5.2` `TestReconnectPausePassThroughNeverLeaksUnlistedToUDP`, `TestAllowPhysicalDHCPFallbackRequiresExplicitDirectWhenPolicySet`, `TestQueryUDPRejectsQuestionMismatchAndNonUDPAddr`, and `TestUnmappedFakeIPReturnsClearErrorWithoutEmptyHostLog`), all 3 Swift suites (`SwiftModelsTests`, `VPNConfigDiscoveryTests`, `DiscoveryV6Tests` with `-O -warnings-as-errors`), and `DirectRoute-1.5.2.pkg` `CDHash` (`d575d36e8775e4f96c2f9b5856ce3db8bff8d1a3`)/signature/`otool -L`/`plutil`/`newsyslog.d` checks pass in `tests/test_pkg_verify.py`. Live upgrade installation (`sudo installer`), Happ coexistence (`149.102.229.178`), live 17/18 site matrix (prior `v1.5.1` run), and PF hygiene were verified on the target Intel macOS host; full multi-VPN `tcpdump` capture tests in `tests/verify_live_leaks.sh` require interactive root execution alongside each active VPN client.

## License

Copyright 2026 arsam (`ar-sam`).

DirectRoute is licensed under the [Apache License, Version 2.0](LICENSE). Third-party open-source attributions are listed in [NOTICE](NOTICE).
