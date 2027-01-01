# Security Policy

## Supported Versions

Security fixes are backported only to the latest minor release line:

| Version | Supported |
| --- | --- |
| `1.5.x` | Yes |
| `<= 1.4.x` | No |

Users on `1.4.x` or earlier should upgrade to the latest `1.5.x` release.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Report vulnerabilities privately through GitHub Security Advisories:

- [Open a private security advisory](https://github.com/ar-sam/DirectRoute-Intel/security/advisories/new)

Include as much of the following as practical:

- Affected version, macOS version, and active VPN client/mode
- Component involved (`DirectRoute.app`, `co.directroute.daemon`, `direct-egress`, PF policy, IPC, or installer scripts)
- Steps to reproduce or a minimal proof of concept
- Security impact (for example, DNS/traffic leak, privilege escalation, IPC bypass, or SSRF)

Reports are triaged on a best-effort basis for this open-source project. Please avoid disclosing details publicly until a fix or mitigation is published.

## Scope and Security Architecture

DirectRoute runs entirely locally on Intel macOS (`x86_64`, macOS 12.0+) with **no telemetry, analytics, or cloud backend**.

### Key Security Boundaries

- **Privileged daemon (`co.directroute.daemon`):** Runs via `launchd` from `/Library/PrivilegedHelperTools/co.directroute.daemon` to manage the `utun*` interface, routing table, ephemeral `SCDynamicStore` DNS, and packet filter rules.
- **Authenticated local IPC:** Communication over `/var/run/co.directroute/control.sock` is framed NDJSON (`1 MiB` max) and authenticated via `LOCAL_PEERTOKEN`, `csops_audittoken`, and a build-time pinned 20-byte `CDHash` (`main.pinnedAppCDHash`) matching the bundled `DirectRoute.app`.
- **Unprivileged egress helper (`direct-egress`):** Spawned under the dedicated `_directroute_direct` user to open `IP_BOUND_IF`/`IPV6_BOUND_IF` sockets and return descriptors over `SCM_RIGHTS`. Startup fails closed if `_directroute_direct` is missing or resolves to UID/GID `0`, and supplementary groups are dropped.
- **Packet Filter anchor (`co.directroute/policy`):** Managed under a delimited `# BEGIN/END co.directroute` anchor in `/etc/pf.conf` (no `load anchor` file path). The persistent `pfctl -E` token is guarded by `flock(2)` and released via `pfctl -X` only on explicit Disable or Uninstall (never `pfctl -d`).
- **DNS and dependency probe hardening:** Outbound UDP/TCP `53`/`853` is blocked in PF (`dr_dns_block`) outside authorized paths; direct dependency probe RPCs enforce pinned-IP dialing, SSRF deny-lists, `Content-Type` allowlists, and decompression size caps.
- **Local state permissions:** Persisted daemon bypass cache (`/Library/Application Support/DirectRoute3/discovered_bypass.json`) is root-validated and stored `0600` inside a `0700` directory; user config files are read via `O_NOFOLLOW` traversal.

### Code Signing and Gatekeeper

Release binaries are ad-hoc signed (`codesign --sign - --options runtime`) and `.pkg` installers are **not** Apple-notarized. Gatekeeper on macOS 15–26 may warn or block double-clicking a downloaded installer. Always verify the release `.pkg` SHA-256 checksum published in the release notes/README before installing.

### Out of Scope

- Missing Apple notarization or Gatekeeper warnings on ad-hoc signed builds
- Vulnerabilities requiring existing `root` access on the local macOS host
- Third-party VPN clients, upstream DNS resolvers, or external firewall rules outside DirectRoute's control
