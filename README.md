# DirectRoute-Intel

[فارسی (Persian)](README-fa.md)

**DirectRoute-Intel** is a lightweight, security-hardened split-tunneling utility for Intel macOS (12+). It routes only explicitly selected domains, subdomains, and IP ranges directly over your physical network interface (`enX`) while keeping all other traffic inside your active VPN tunnel.

---

## Key Features

- **Zero-Leak Interface-Scoped Routing (`-ifscope`):** Uses macOS interface-scoped host routes (`route -n add -host <ip> -ifscope <iface> <gateway>`) combined with `IP_BOUND_IF` / `IPV6_BOUND_IF` in `source/engine.c`. Other applications and unrelated domains sharing the same CDN IP remain routed through the VPN.
- **Standard macOS Installer (`.pkg`):** Installs cleanly into `/Applications/DirectRoute.app` with no terminal steps required.
- **Zero Repeated Admin Prompts:** During `.pkg` installation, `packaging/postinstall` installs `/Library/Application Support/DirectRoute3/route-helper` (`root:wheel`, `04755`), allowing `App.swift` and `engine.c` to manage `-ifscope` routes and system PAC settings without repeated password dialogs.
- **Lightweight & Low Footprint:**
  - `engine` runs as a per-user `LaunchAgent` (`co.directroute.v3`) listening on `127.0.0.1:18764` (SOCKS5 + PAC).
  - `route-helper` runs on demand and exits immediately (**0 KB idle RAM**).
  - Rotating error logs at `~/Library/Logs/DirectRoute3/directroute.log` capped at 256 KB (`128 KB` active + `128 KB` `.1` backup, mode `0600`, `O_NOFOLLOW`).
- **Security Hardening:**
  - Strict `Host: 127.0.0.1:18764` check and `X-Content-Type-Options: nosniff` on `/proxy.pac` to prevent XSSI exclusion-list leaks.
  - `route-helper` validates public IPv4 targets (`public_v4`), `en[0-9]+` interfaces, and sanitized `execve` environments.
  - UDP/53 + TCP/53 interface-bound DNS resolution (`dnsquery`) with `getaddrinfo()` fallback.

---

## Installation

1. Download **`DirectRoute-0.4.0.pkg`** from [Releases](https://github.com/ar-sam/DirectRoute-Intel/releases).
2. Double-click the `.pkg` file and complete the standard macOS Installer (prompts once for your administrator password).
3. Open **DirectRoute** from `/Applications/DirectRoute.app`, add your destination domains (e.g. `example.com` or `*.example.com`), and click **Turn on**.

> **Browser Note:** Safari, Chrome, and Chromium-based browsers follow macOS System PAC automatically. In Firefox, ensure **Settings → Network Settings → Use system proxy settings** is enabled.

---

## Building from Source

Requires Apple Command Line Tools (`clang` and `swiftc`) on Intel macOS 12+:

```bash
./build-pkg.sh
```

This compiles `source/engine.c`, `source/route-helper.c`, and `source/App.swift`, ad-hoc signs the bundle, and generates `DirectRoute-0.4.0.pkg`.

---

## Uninstallation

1. Open DirectRoute and click **Off / restore**, then quit the app.
2. Run `./Uninstall.command` from the project directory.

---

## Project Structure

- `source/App.swift` — SwiftUI menu bar & window app, `ProxyOwner`, `Store`, and route management
- `source/engine.c` — Local SOCKS5 + PAC server (`127.0.0.1:18764`), DNS & `IP_BOUND_IF` connector
- `source/route-helper.c` — Minimal `setuid` helper for `-ifscope` routes and `networksetup` PAC toggle
- `packaging/postinstall` — `.pkg` installer post-install script
- `build-pkg.sh` — Builds and packages `DirectRoute-0.4.0.pkg`
- `Uninstall.command` — Clean uninstaller script
- `tests/` — Unit tests for engine and PAC generation
