# Changelog

All notable changes to DirectRoute for Intel macOS (`x86_64`, macOS 12.0+) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.5.2] - 2027-01-02

### Security

- Closed plaintext DNS leak during `ReconnectPause`: `handleReconnectPausePassThrough` (`dns/dns.go`) now enforces `policy.DNSModeEncrypted` for unlisted domains, `s.policy == nil`, and explicit `ActionVPN`/`ActionBlock` rules, failing closed with `SERVFAIL` when DoH/DoT is unavailable.
- Tightened `allowPhysicalDHCPFallback` (`dns/dns.go`) to require explicit `policy.ActionDirect` whenever a policy is attached (default-deny for unlisted domains).
- Hardened `queryUDP` (`dns/dns.go`) to verify the echoed Question section (normalized QNAME, QTYPE, QCLASS) in addition to TXID and source IP, and made `matchesExpectedAddr` fail closed on `nil`, invalid, non-`*net.UDPAddr`, and typed-nil addresses.

### Fixed

- Added missing bogon prefixes `192.0.0.0/24`, `100::/64`, and `2001:db8::/32` to `IsSinkholedOrBogonIP`.
- Removed the duplicate `[WARN]` prefix from `warnFallbackUsed`.
- Returned `unmapped fake-ip (no domain/SNI)` cleanly in `router/stack.go` when `isFakeIP` has an empty host instead of emitting `vpn dns resolve failed for :` warnings during `utun` re-arming.

## [1.5.1] - 2027-01-02

### Added

- Bounded physical `en0` DHCP UDP/53 fallback (`1500ms`) for `ActionDirect` + `dnsMode: "auto"` rules when international DoH/DoT (`853`/`443`) is blackholed or both encrypted circuit breakers are open (`dns/dns.go`), with cache provenance (`fallback bool`, TTL clamped `[5s, 60s]`, flushed on breaker recovery) and rate-limited `[WARN]` logging (`1/60s`). Never triggered for `dnsMode: "encrypted"`, `ActionVPN`, `ActionBlock`, `ErrDNSSinkholed`, or authentic encrypted `NXDOMAIN`/`NOERROR`/`NODATA`.

### Fixed

- Hardened `IsSinkholedOrBogonIP`, `ExtractValidARecords`, and `validateWireResponse` with `ip.Unmap()`, mixed-answer taint-all rejection (`10.10.34.0/24`, RFC 1918, `100.64.0.0/10`, `198.18.0.0/15`, TEST-NETs, multicast/reserved, and non-global IPv6), and TXID + source-IP verification in `queryUDP`.
- Updated `isCandidateFakePoolVPNRange` (`router/stack.go`) to unconditionally exclude DirectRoute's active `r.pool.Prefix()` and `r.gracePools`, preventing evicted/post-restart `198.19.0.0/16` Fake-IPs from being misclassified as Happ `198.18.0.0/15` Fake-IPs.

## [1.5.0] - 2027-01-02

### Added

- PF-only Fail-Closed policy engine under the atomic `co.directroute/policy` child anchor and a delimited `# BEGIN/END co.directroute` block in `/etc/pf.conf` (without a `load anchor` file path), preserving live third-party NAT/RDR anchors such as `amn/*`.
- Persistent `pfctl -E` reference token lifecycle guarded by `flock(2)` (`/var/run/co.directroute/pf.token.lock`), adopted across daemon restarts/upgrades and released via `pfctl -X` only on explicit Disable or Uninstall (never `pfctl -d`).
- Scoped 60-second `ReconnectPause` mode (`PolicyModeReconnectPause`) keeping the PF anchor and token active while placing `<vpn_bypass_ips>`, `<vpn_bypass_pinned>`, and `<vpn_bypass_cdn>` strictly above `dr_reconnect_pause`; enforces monotonic-stripped wall-clock deadlines across macOS sleep/wake, ignores stale timer epochs, and auto-cancels on VPN UP.
- L7 local DNS gatekeeper (`dns/vpn_bypass.go`) with synchronous PF table population prior to allowlisted DNS replies, TTL clamping (`5..15s` Fail-Closed, `1..5s` ReconnectPause), shared-CDN quarantine (`<vpn_bypass_cdn>` scoped to configured ports defaulting to `443/tcp,udp`), bogon/RFC1918/`10.10.34.0/24`/`FakeDNSIP` rejection, and stateful `BypassDoHBreaker` (`60s -> 300s -> 900s`).
- Root-validated persistent VPN bypass cache at `/Library/Application Support/DirectRoute3/discovered_bypass.json` (`0600` inside `0700`) written atomically, paired with `VPNConfigDiscovery` `scanOK` and Reality-safe parsing.
- Advisory `VPN Stalled` tunnel health badge powered by passive 64-bit `sysctl(NET_RT_IFLIST2)` (`RTM_IFINFO2` / `if_msghdr2`) TX/RX counters (`dr_if_traffic_bytes`), replacing synthetic tunnel-kill probes.
- Proto+port-scoped `ownerPID` peer pinning for `IP_BOUND_IF` TUN VPNs such as Happ (`dr_scan_pid_peers` + `DiscoverRemotePeerEndpointsForPID`, TCP `TSI_S_ESTABLISHED` and connected UDP bound to `PhysicalIP`, excluding ports `0/53/853/80`, `100.64.0.0/10`, `198.18.0.0/15`, `10.10.34.0/24`, and `DefaultDoHPinnedIPs()`, capped at `4`, retained across `Armed -> FailClosed` and cleared on `Disable()` or physical IF/GW change).
- XNU-native TUN outer peer `/32` pinning (`DiscoverTUNOuterPeerIPs`) and `CustomDoHBootstrapIP` synchronization into `<doh_pinned_ips>`.

### Changed

- Decoupled the physical routing plane during Fail-Closed by restoring native physical default routes while enforcing outbound blocks in PF rather than trapping traffic with `/2` capture routes.
- `dr_dns_block` rules (outbound UDP/TCP `53`/`853`) are now scoped to physical interfaces in `Armed` (and `ReconnectPause` when a VPN interface is active) and to `! lo0` in `FailClosed` so stale `utun` interfaces cannot leak DNS.
- Increased the default `pfctl` command timeout to `5s` to avoid spurious kills under CPU load, preserving prior cached PF state on `QueryInfo` timeout errors.
- `Shutdown` and `CleanupWithError` now flush `co.directroute/policy` via a single `pfctl -a co.directroute/policy -F all` (with 2-attempt retry, `5s` per attempt, clearing all persistent tables on Darwin) followed by best-effort legacy `dr_bypass -F all`, without releasing the enable token on restart/upgrade.
- `SyncBypassTables` uses per-table `lastSynced` dirty-diff caching (`0` forks when unchanged, `1` fork when a single table changes), aborts immediately on `Disable()` via `opCtx`/`anchorGen`, and aggregates errors (`errors.Join`) instead of short-circuiting.
- Increased DNS gatekeeper `SyncBypassTables` timeout (`4s`), IPC detached `disable` timeout (`30s`), and uninstall `launchctl bootout` timeout (`15s`).

### Fixed

- Rejected `utun` interfaces lacking `IFF_UP` (`net.FlagUp`) in `ifaceSnapHasRoutableTunnel` and skipped repeated `orderedStandbyTeardownLocked` calls/logs when already in clean `Standby` (`!AnchorInstalled() && !HasCaptureInstalled()`), eliminating transition flap spam during Happ reconnects.
- Fixed `Disable()` PF teardown lockout under CPU load by removing 4 redundant `-T flush` calls before `pfctl -a co.directroute/policy -F all`, splitting explicit `Disable` budgets onto independent `context.WithoutCancel(ctx)` deadlines (`FlushAll` `4s`, `CleanupWithError` `12s`, `ReleaseToken` `6s`), keeping `ReleaseToken` idempotent against `pfctl -s References`, propagating errors via `DisableWithError` with `pfDirty` tracking (no false-green `Standby`), and syncing `<doh_pinned_ips>` while `Armed` (`5s` timeout).
- `extractTUNOuterPeerIPsFromRIB` now accepts explicit `/32` `UGSc` host-gateway routes (`RTF_GATEWAY|RTF_STATIC|RTF_CLONING`, even without `RTF_HOST`), rejects `RTF_WASCLONED`, `RTF_IFSCOPE`, `RTF_LOCAL`, `RTF_LLINFO`, `RTF_REJECT`, `RTF_BLACKHOLE`, `RTF_MULTICAST`, and non-`/32` masks, and excludes `DefaultDoHPinnedIPs()` and `CustomDoHBootstrapIP` from `<vpn_bypass_pinned>`.
- Fixed cold-start PF table ordering so `ApplyPolicy` creates persistent tables before `SyncBypassTables` runs, eliminating `Table does not exist` errors on initial arm.
- Added partial-commit rollback in `PauseKillSwitch` to release a newly acquired PF token if `EnsureLiveRootAnchor` or `ApplyPolicy(reconnect_pause)` fails while `pfFailClosedActive` is false.
- Retried `KillStatesByLabel` once after a short backoff on transient `pfctl` errors so pause-era states are not left alive during CPU spikes.
- Prevented `enterFailClosedPFLocked` from flushing `/2` capture routes if `ApplyPolicy(fail_closed)` fails, keeping fail-closed protection active and retryable.
- Dropped non-initial IPv4 fragments and non-`FakeDNSIP` packets in `FailClosedDropNonDNS`.
- Reset the stall detection window on idle TX gaps so isolated keepalive packets do not trigger false `VPN Stalled` badges.
- Skipped VPN bypass scanning during daemon `--cleanup` mode.

### Security

- Hardened `egress/client.go` to fail closed (`ErrDirectEgressUserMissing`) when running as `root` if `_directroute_direct` lookup fails, fails to parse, or resolves to UID/GID `0`, while dropping supplementary groups (`Groups: [gid], NoSetGroups: false`).

## [1.4.1] - 2026-12-30

### Fixed

- Fixed an immediate `SIGILL` crash when turning on DirectRoute with non-octet-aligned CIDRs (such as `172.16.0.0/12`, `/20`, `/25`, `/31`, `/60`, `/65`, or `/127`) caused by overflowing `UInt8(0xFF << (8 - remBits))` in `RuleCompiler.swift`. Added regression tests for IPv4/IPv6 non-octet masks and overlap checks.

## [1.4.0] - 2026-12-30

### Added

- Hybrid two-stage dependency discovery: Stage 1 static subresource pre-scan (`StaticScanner.swift` via `libxml2` `HTML_PARSE_NONET` and pure-Swift CSS lexer, with optional ISP-leak-warned direct probe RPCs) and Stage 2 live passive flow capture (`start_capture` / `poll_capture` / `stop_capture` with baseline subtraction and RAM-only `tempApexDirect` CAS overlay).
- Schema v6 acyclic parent/child rule graph with atomic `v5 -> v6` migration (backing up `settings.v5.backup.json`), `PSLResolver`, 5-tier `DomainClassifier`, zero-network `OfflineRuleAuditor`, and active-route `BatchScanner`.
- Scaled policy engine from `512` to `2048` rules with lock-free `atomic.Pointer` reverse-label suffix and prefix-length CIDR maps, stripped `WireRule` IPC payloads, and a dedicated `.userInteractive` `controlQueue`.

### Changed

- Relabeled `strictUnlisted` honestly as allowlist-only mode with a zero-VPN-rule confirmation alert and a loud banner with 1-click Turn Off across Overview, Destinations, and Popover.
- Moved deferred TCP/QUIC dials off `utunReadLoop`, detached singleflight DNS contexts, bounded `aCache` to `2048`, and moved `pfctl` synchronization outside `DaemonApp.mu`.

### Fixed

- Fixed eager `defer releaseFake()` double-release, UDP DNS TXID verification, `TypeSVCB` (64) sanitization, `pumpSOCKS5UDPReplies` fragmentation, and `ActionVPN` Real-IP fallback on explicit `ActionDirect` CIDR collisions.

### Security

- Added SSRF deny-lists (including `100.64.0.0/10`, `::ffff:0:0/96`, and `64:ff9b::/96`), `Content-Type` allowlists, pre/post-decompression size caps (`2 MiB` raw, `384 KiB` HTML, `128 KiB` CSS), UTF-8/NUL sanitization, and pinned-IP dialing on direct dependency probe RPCs.

## [1.3.2] - 2026-12-26

### Added

- Browser-agnostic `ActionVPN` Real-IP DNS mode (`vpnDNSMode: "realIP"` default) eliminating Chromium Local Network Access (LNA) blocks on sandboxed iframes while keeping `ActionDirect` on `100.126.0.0/16` Fake-IP; reversible via `"fakeIP"`.
- `TypeHTTPS` (65) forwarding over `IP_BOUND_IF(vpnIfIdx)` with `StripHTTPSSvcParams` stripping `ipv4hint`, `ech`, and (when no VPN IPv6) `ipv6hint` while preserving `alpn`.
- Dynamic `effectiveUTUNMTU` (`[1280, 1500]`) and RFC 791 IPv4 UDP reply fragmentation (`BuildIPv4UDPReplyFragments`) to prevent HTTP/3/QUIC blackholes over `utun`.
- Atomic `utun`/UDP drop telemetry counters, `TelemetrySnapshot()`, and 5-second rate-limited warnings.

### Changed

- Raised `maxConcurrentUDPDials` (`32 -> 64`) and `maxPendingUDPPackets` (`8 -> 16`), and added a bounded `vpnRealIPDomains` LRU (`1024`, `10m`) for hot-reload flow eviction.

### Fixed

- Bounded `vpnDNSCache` to `2048` entries with stale eviction and rejected unsafe Real-IP answers (Fake-IP, loopback, unspecified, link-local, RFC1918, and explicit `ActionDirect` collisions).

## [1.3.1] - 2026-12-24

### Added

- Per-app Direct exclusions (schema v5) with `AppTracker`, `MatchSocketBatch`, and `AppDiscovery.swift`, enforcing `ActionBlock`/`ActionVPN` DNS precedence before `directRealIP` on both UDP/53 and TCP/53.
- Active tunnel health probing over `IP_BOUND_IF(vpnIfIdx)` with fail-closed `vpnDegraded` detection and recovery probing.
- Autonomous daemon-side VPN config endpoint discovery using hop-by-hop `openat(..., O_NOFOLLOW | O_DIRECTORY)` traversal without `seteuid`.
- Symlink-safe PID file, `SIGHUP` log reopen, and `/etc/newsyslog.d/co.directroute.conf` rotation (`5120 KB x 5`).

### Fixed

- Removed stale interface-name cache short-circuits in `EnsureIfScopeRoutesWithIP`, verifying the live kernel RIB on every arm/reconcile; fixed `logWarn()` deadlock under `rm.mu` and added partial IPv4 rollback on IPv6 failure.
- Replaced wildcard `.appex` exemptions with exact `com.apple.networkextension.packet-tunnel` classification and `(ifName, ifIndex)` owner caching.
- Ordered `Disable()` teardown cleanly and moved UDP DNS/dials off `utunReadLoop`.
- Hardened `dr_realpath_nofollow` with `O_NONBLOCK` and `F_GETPATH`.

## [1.2.1] - 2026-12-23

### Added

- Dedicated VPN bypass DNS (`VPNBypassDomainSet` and `LearnedVPNBypassSet`) returning Real IPs (`TTL <= 60s`) for VPN server hostnames across all states, with multi-tenant CDN denylist and LRU-256 / 24h eviction.
- Unprivileged `VPNConfigDiscovery.swift` parser (`O_NOFOLLOW`, `256 KB` cap) and editable `vpnBypassDomains` in Settings.
- Dual reactive hooks (`Hook B1`/`Hook B2`), IPsec/IKEv2 bypass (ESP `50`, UDP `500`/`4500`), adaptive Fake-IP TTL (`5s` Armed, `1s` Grace/FailClosed), `pause_kill_switch` (`60s`), and bilingual `vpnBlockAlert` banner.

### Changed

- Entered `Grace` strictly on the `Armed -> dropped` edge, filtering `/32` host-route noise, freezing grace timers on `PowerWillSleep`, and recovering on `PowerDidWake`.
- Expanded 3-tier VPN process classification and added watchdog telemetry.

## [1.2.0] - 2026-12-22

### Added

- Deterministic 3-tier FIB tunnel election with `AF_SYSTEM`/`utun_control` PID attribution, expanded `SCDynamicStore` watching, and service-scoped DNS discovery for coexisting VPN clients.
- Orthogonal `vpnEpochCtx`/`directEpochCtx` epochs and `RouteClass` tagging so switching VPNs preserves Direct TCP/UDP/QUIC sessions.
- Two-phase fail-closed `6s` transition grace window, `StateRetrying` exponential backoff (`250ms -> 5s`), optional `strictKillSwitch`, and verified Proxy-mode election (`TUN > Proxy`).
- Split Direct DNS (domestic `.ir`/built-in portals via physical DHCP with targeted sinkhole filtering; foreign Direct via pooled HTTP/2 DoH and pipelined RFC 7766 DoT with zero plaintext fallback).
- `direct-egress` `OP_CANCEL` support (`MAX_INFLIGHT = 256`), Happy Eyeballs v2 Direct TCP, and `KeyableMenubarPanel` (`.nonactivatingPanel` `NSPanel`) replacing `NSPopover`.

### Changed

- Moved Fake-IP permanently from `198.19.0.0/16` to `100.126.0.0/16` (`TTL=5s`) to eliminate collisions with `198.18.0.0/15` tunnel stacks, and fixed `UTUNMTU = 1280`.

[Unreleased]: https://github.com/ar-sam/DirectRoute-Intel/compare/v1.5.0...HEAD
[1.5.0]: https://github.com/ar-sam/DirectRoute-Intel/releases/tag/v1.5.0
[1.4.1]: https://github.com/ar-sam/DirectRoute-Intel/releases/tag/v1.4.1
[1.4.0]: https://github.com/ar-sam/DirectRoute-Intel/releases/tag/v1.4.0
[1.3.2]: https://github.com/ar-sam/DirectRoute-Intel/releases/tag/v1.3.2
[1.3.1]: https://github.com/ar-sam/DirectRoute-Intel/releases/tag/v1.3.1
[1.2.1]: https://github.com/ar-sam/DirectRoute-Intel/releases/tag/v1.2.1
[1.2.0]: https://github.com/ar-sam/DirectRoute-Intel/releases/tag/v1.2.0
