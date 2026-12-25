# DirectRoute نسخهٔ ۱٫۳٫۲ برای مک اینتل (macOS 12+)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

[English](README.md) · [گزارش بررسی فنی](AUDIT-fa.md) · [صفحهٔ انتشار](https://github.com/ar-sam/DirectRoute-Intel/releases/latest) · [مجوز](LICENSE)

DirectRoute یک سامانهٔ بومی تفکیک ترافیک (Split-Tunneling) برای مک اینتل (`x86_64`، macOS 12.0 به بالا) است تا وب‌سایت‌ها، سرویس‌ها و اپلیکیشن‌های انتخابی شما (مانند بانک‌ها، درگاه‌های پرداخت، سامانه‌های دولتی و سایت‌های داخلی) بدون نیاز به قطع VPN، به‌صورت خام از اینترنت اصلی عبور کنند و سایر ترافیک TCP، ‏UDP، ‏DNS، ‏QUIC و WebRTC به‌صورت امن داخل VPN فعال باقی بماند.

## تغییرات کلیدی نسخهٔ ۱٫۳٫۲ (رفع مشکل `LNA` مرورگرها با `Real-IP`، تکه‌تکه‌کردن `UDP/QUIC` و دیدپذیری خطاها)
- **حالت `Real-IP` برای `ActionVPN` بدون وابستگی به تنظیمات مرورگر (`dns.go`، `main.go`، `ipc/`):** مقدار پیش‌فرض `vpnDNSMode` روی `"realIP"` قرار گرفت تا دامنه‌های عمومی و `ChatGPT` (`chatgpt.com`، `web-sandbox.oaiusercontent.com`) به‌جای آدرس مصنوعی `100.126.0.0/16`، آی‌پی واقعی عمومی از `VPNDNS` بگیرند و محدودیت `Local Network Access (LNA)` روی کادرهای sandboxed در کروم، سافاری، فایرفاکس و Electron برطرف شود. دامنه‌های `ActionDirect` برای صفر تداخل در CDN مشترک روی `Fake-IP` باقی می‌مانند؛ فیلتر امنیتی ضدنشت، سقف `TTL` (`30s` عمومی / `15s` بدون stale fallback برای `Happ 198.18.0.0/15`)، رفتار `Fail-Closed` (`SERVFAIL`)، سقوط امن `Proxy-mode` به `Fake-IP` و سقف `2048` ورودی برای `vpnDNSCache` اعمال شده است.
- **پاک‌سازی `TypeHTTPS` (65) و اتصال `SetForwardFunc` (`dns.go`، `stack.go`، `main.go`):** فوروارد کوئری‌های غیر-`A` برای `ActionVPN` روی `IP_BOUND_IF(vpnIfIdx)` (`ForwardVPNWireQuery` با UDP + TCP/53). حذف `ipv4hint` (4)، `ech` (5) و `ipv6hint` (6 در نبود `hasVPNIPv6`) با حفظ `alpn="h3,h2"` برای اتصال سریع `HTTP/3`.
- **`effectiveUTUNMTU` پویا و تکه‌تکه‌کردن `RFC 791` برای `UDP` (`icmp.go`، `stack.go`، `main.go`):** افزودن `BuildIPv4UDPReplyFragments` با تراز ۸ بایتی و محاسبه یک‌باره `UDP checksum` به‌همراه محاسبهٔ پویای `MTU` از `en0`/`vpnIF` در بازهٔ `[1280, 1500]`.
- **حذف حذف‌های بی‌صدا و تله‌متری `UDP/UTUN` (`stack.go`، `nat.go`):** ثبت خطای `utunFile.Write`، شمارنده‌های اتمیک (`utunWriteErrTotal`، `utunWriteEMSGSIZE`، `utunWriteENOBUFS`، `udpDialSemDrops`، `udpPendingPktDrops`، `udpNATFullDrops`)، `TelemetrySnapshot()`، لاگ محدودشدهٔ ۵ ثانیه‌ای، افزایش ظرفیت `maxConcurrentUDPDials=64` و `maxPendingUDPPackets=16` و شاخص معکوس `vpnRealIPDomains` (`1024`) برای `EvictChangedFlows`.

## تغییرات کلیدی نسخهٔ ۱٫۳٫۱ (خودترمیمی ضدقفل و استثنای اپلیکیشن‌ها)
- **خودترمیمی مسیرهای `-ifscope` و رفع ددلاک (`routes.go`):** حذف تکیه بر کش نام رابط در `EnsureIfScopeRoutesWithIP` و بررسی RIB زندهٔ کرنل در هر reconcile تا در صورت قطع و بازسازی هم‌نام `utun17` (با `ifIndex` جدید)، مسیر `default -interface <vpnIF> -ifscope <vpnIF>` فوراً بازسازی شود. شرط `vpnIP.Unmap().Is4()`، عدم تصاحب مالکیت روی `EEXIST`، رفع ددلاک `logWarn()` زیر `rm.mu`، rollback روی خطای IPv6 و اجرای `bringUTUNDownLocked()` در `FlushAll()`.
- **تشخیص دقیق `.appex`های `packet-tunnel` و کش مالک `utun` (`proc.go`، `discover.go`، `shim.c`):** حذف تطبیق wildcard همهٔ `.appex`ها (که حدود ۶۷ اکستنشن غیرمرتبط مثل `WallpaperAerialsExtension` را اشتباهاً معاف می‌کرد) و حذف `neagent`/`nesessionmanager`؛ بررسی `Info.plist` برای `com.apple.networkextension.packet-tunnel`، ذخیرهٔ sticky مسیر مالک قبلی `utun`، کلیدبندی کش `GetUTUNOwnerPIDForIndex` بر اساس `(ifName, ifIndex)` (`10s` مثبت / `500ms` منفی) و کشف DNS واقعی OpenVPN Connect از کلیدهای `OpenVPNConnectOrig*` و `State:/Network/Global/DNS` (با فیلتر ضدنشت ISP DNS).
- **پروب سلامت فعال تونل و بازیابی خودکار (`health.go`، `manager.go`):** تشخیص تونل زامبی روی `IP_BOUND_IF(vpnIfIdx)` با قفل `probeInFlight`، توقف پروب هنگام رشد `ifi_ibytes`، تست موازی DNS (`1000ms` با بررسی TXID) سپس TCP/443، `self-heal` با cooldown سی‌ثانیه‌ای، حالت `vpnDegraded` بدون split-brain (با هشدار/آیکون دوزبانه در UI)، بررسی بازیابی سریع (`2s → 10s`)، مصونیت در برابر تغییر ظاهری `ActiveVPN.Kind` و safety re-check در `fail-closed` (`2s → 5s`).
- **کشف امن و خودکار endpointهای VPN داخل دیمن (`safe_user_fs.go`، `vpn_discovery.go`):** پیمایش امن پوشه‌های کاربر لاگین‌شده (`OpenVPN Connect`، `WireGuard`، `AmneziaVPN`، `AmneziaVPN.ORG`، `Happ/profiles`، `Clash Verge Rev`، `sing-box`، `xray`) با `openat(..., O_NOFOLLOW | O_DIRECTORY)` بدون `seteuid`. استخراج فقط endpointهای انتقال (بدون `sni`/`host` یا outboundهای `dns`/`direct`/`block`)، جدا از لیست ارسالی UI.
- **خروج و `Disable()` کامل، UDP غیربلاک‌کننده و بازگشت سریع کروم/Antigravity (`stack.go`، `main.go`، `DaemonClient.swift`، `App.swift`):** انتقال dial و DNS بالای UDP به گوروتین محدود (`32`) با `context` وابسته به `epoch`، حفظ `DeadVPNIP` برای RST فوری جریان‌های کهنه هنگام `fail-closed`، پاک‌سازی مرتب در `Disable()` (بستن `rtr`/`utunFile`/`dnsSrv` پس از فلاش DNS و `FlushAll`) و افزایش تایم‌اوت خروج اپ به `5.0s` (سقف `5.5s`).
- **استثنای اپ‌به‌اپ و اولویت DNS (v1.3.0+):** اسکیمای **v5** برای مسیریابی مستقیم بر اساس اپلیکیشن (`AppTracker`، `MatchSocketBatch`، `AppDiscovery.swift`، رفع ارسال `excludedApps: []`، بررسی تکراری `relinkExcludedApp` و فیلتر observerهای `NSWorkspace`). اعمال اولویت `ActionBlock` ← `NXDOMAIN` و `ActionVPN` صریح ← Fake-IP پیش از `directRealIP` روی **هر دو UDP/53 و TCP/53**.
- **چرخش لاگ و سخت‌سازی RPC:** سریال‌سازی `pendingExcludedApps` با `rpcMu` و شمارندهٔ یکنوا، اعتبارسنجی DoH/DoT پیش از تغییر state، فایل PID امن (`/var/run/co.directroute/directrouted.pid`)، بازکردن مجدد `daemon.err.log` روی `SIGHUP` (`O_NOFOLLOW|O_CLOEXEC` + `Dup2`)، پیکربندی `/etc/newsyslog.d/co.directroute.conf` (`5120 KB × 5`) و سخت‌سازی `dr_realpath_nofollow` با `O_NONBLOCK` + `F_GETPATH`.

## تغییرات کلیدی نسخهٔ ۱٫۲٫۱ (جلوگیری از قفل اتصال مجدد VPNها)
- **معافیت اختصاصی DNS سرورهای VPN (`VPNBypassDomainSet` و `LearnedVPNBypassSet`):** برگرداندن آی‌پی واقعی (`TTL <= 60s`، اولویت DoH/DoT با بودجهٔ `1.5s` و fallback به DHCP DNS روی `en0` با فیلتر sinkhole) در تمام حالت‌ها (`Armed`، `Grace`، `FailClosed`) با لیست ممنوعهٔ CDNهای چندمستأجری و LRU-256 / ۲۴ ساعته.
- **استخراج امن نام سرورها (`VPNConfigDiscovery.swift`):** خواندن غیرممتاز با `O_NOFOLLOW`، سقف `256 KB` و اعتبارسنجی سختگیرانهٔ FQDN از پروفایل‌های OpenVPN Connect، WireGuard/AmneziaWG و Happ/Clash/sing-box/xray به‌همراه بخش ویرایش `vpnBypassDomains` در تنظیمات.
- **قلاب‌های دوگانه `Hook B1`/`Hook B2` و TTL تطبیقی:** حذف شرط `!isFakeIP` در هر ۳ مسیر معافیت VPN در `stack.go` (ارتقای دامنه، ارسال TCP `RST` / ICMPv4 Port Unreachable و فلاش محدود DNS)، رهگیری و حذف روت‌های جعلی `/32` داخل محدودهٔ Fake-IP در `AF_ROUTE`، استثنای IPsec/IKEv2 (ESP `50`، UDP `500`/`4500`) و TTL برابر `5s` در `Armed` / `1s` در `Grace` و `FailClosed`.
- **ماشین حالت لبه-محور و `Sleep/Wake`:** ورود به `Grace` صرفاً روی لبهٔ `Armed → dropped` (رفع طوفان ریست تایمر و افزایش `epoch` در برابر روت‌های `/32`)، فریز تایمر روی `PowerWillSleep` و بازیابی منظم روی `PowerDidWake`.
- **طبقه‌بندی ۳-سطحی، Watchdog و هشدار دوزبانه:** افزودن معافیت‌های `neagent`، `nesessionmanager`، `racoon`، `amneziavpn`، `charon`، `wireguard`، `tailscaled`، `mullvad-daemon`، `hiddify` و `*.appex` با کش `2s`/`5s`، اصلاح لاگ و متن `strictKillSwitch`، افزودن `pause_kill_switch` (۶۰ ثانیه با بازگشت خودکار) و بنر دوزبانهٔ فارسی/انگلیسی بازیابی اتصال.

## تغییرات کلیدی نسخهٔ ۱٫۲٫۰

### تعویض لحظه‌ای و بدون قطعی VPN
- **انتخاب قطعی تونل و تشخیص مالکیت واقعی `utun_control`:** جایگزینی ترتیب تصادفی `net.Interfaces()` و بررسی سراسری نام پروسس با رتبه‌بندی سه‌مرحله‌ای FIB (`PrimaryInterface` → سرویس فعال `State:/Network/Service/*/IPv4` → مالک مسیرهای `0/1` و `128/1`) و تشخیص مالک واقعی هر `utunN` از طریق سوکت `AF_SYSTEM`/`com.apple.net.utun_control` (`sc_unit == N+1` با کش ۳۰ ثانیه‌ای). پشتیبانی دقیق از حضور هم‌زمان **Happ**، **OpenVPN Connect** و **AmneziaVPN** (شامل افزودن `AmneziaVPN-service`).
- **گسترش شنود `SCDynamicStore` و کشف DNS اختصاصی سرویس:** پایش `State:/Network/Global/{IPv4,DNS,Proxies}` به‌همراه الگوهای `Service/*`، `Interface/utun*` و `Setup:/Network/Service/*/DNS`؛ خواندن DNSهای `Setup:/` منحصراً از سرویس منطبق با رابط VPN فعال تا DNSهای قدیمی نشت نکنند.
- **Epochهای متعامد (صفر خسارت جانبی):** جایگزینی باطل‌سازی سراسری با contextهای مستقل `vpnEpochCtx`/`directEpochCtx` و برچسب `RouteClass` روی جریان‌های TCP و UDP NAT. هنگام تغییر VPN تنها جریان‌های متصل به VPN قدیمی ریست/حذف می‌شوند و ۱۰۰٪ جریان‌های Direct (TCP و UDP/QUIC) دست‌نخورده باقی می‌مانند.
- **پنجرهٔ انتقال دو‌مرحله‌ای و `StateRetrying`:** هنگام قطع یا جابه‌جایی VPN، یک پنجرهٔ `6s` به‌صورت Fail-Closed (`VPNTransitioning=true`) با معافیت پروسه‌های VPN فعال می‌شود تا VPN جدید بدون deadlock متصل شود؛ عملیات تغییر مسیر با `transitionEpoch` یکنواخت سریال‌سازی شده‌اند. پس از پایان پنجره (در صورت خاموش بودن **`strictKillSwitch`**) به `Standby` منظم (حذف مسیرها، پایین آوردن `utun` و فلاش DNS) برمی‌گردد؛ خطاهای گذرای شبکه با `StateRetrying` (`250ms → 5s`) بازیابی می‌شوند. گزینهٔ **Emergency Disarm** یک‌کلیک در منو برای حالت `strictKillSwitch` در دسترس است.
- **حالت Proxy تأییدشده:** تقدم مطلق `TUN > Proxy`؛ فعال‌سازی فقط زمانی که `State:/Network/Global/Proxies` به `127.0.0.1:<port>` اشاره کند یا `customProxyPort` تنظیم شده باشد و تست سلامت SOCKS5/HTTP پاس شود.

### مقاومت در برابر اینترنت ناپایدار ایران
- **رنج دائمی `100.126.0.0/16` برای Fake-IP (`TTL=5s`):** حذف همیشگی تداخل با `198.18.0.0/15` اپلیکیشن Happ و پرهیز از `100.64.0.0/10` (Tailscale/CGNAT) هنگام راه‌اندازی. جایگزینی استثنای هاردکد `198.19.0.1` با آی‌پی پویای درگاه فعال و پاک‌سازی مسیرهای یتیم `198.19.0.0/16` در `StartupOrphanSweep`.
- **Split Direct DNS و کانکشن‌پول پایدار DoH/DoT:**
  - دامنه‌های داخلی (`.ir`، پسوندهای ایرانی پیش‌فرض مثل `digikala.com`، `zarinpal.com`، `aparat.com`، `blubank.com` و قوانین دارای `dnsMode: localDHCP`) از DHCP فیزیکی `en0` با فیلتر دقیق sinkhole (`10.10.34.0/24`، `0.0.0.0`، `::`، و `127.0.0.1` غیر-localhost رد، اما RFC 1918 مشروع LAN مجاز) حل می‌شوند.
  - دامنه‌های مستقیم غیرداخلی (و `dnsMode: encrypted`) منحصراً از **DoH/DoT رمزنگاری‌شده با کانکشن‌پول HTTP/2 و TLS پایدار (RFC 7766)**، bootstrap عددی IP-literal، hedging (`350ms`، بودجه `2.2s`)، breaker نیمه‌باز (`4` خطا، `10s → 60s`)، `singleflight` + `stale-if-error` ۱۵ دقیقه‌ای (`TTL=5s`) و پشتیبانی از DoH/DoT سفارشی استفاده می‌کنند (**صفر fallback خام به `UDP/53`**).
  - فوروارد انواع رکورد غیر از `A/AAAA/HTTPS` (`TXT`, `SRV`, `MX`, `CNAME`, `PTR`, `CAA`, `SVCB`).
- **`UTUNMTU = 1280` ثابت:** حذف blackhole شدن TLS 1.3 Post-Quantum ClientHello و QUIC روی تونل‌های دوتایی و اینترنت موبایل/PPPoE ایران.
- **`OP_CANCEL` و `MAX_INFLIGHT = 256` در `direct-egress`:** لغو مشورتی درخواست‌های TCP با `req_id` یکنواخت ۶۴ بیتی، مذاکرهٔ قابلیت و بستن تضمینی FDهای یتیم `SCM_RIGHTS` برای جلوگیری از `EBUSY`.
- **Happy Eyeballs v2 برای Direct TCP:** شماره‌گیری موازی (`250ms` stagger، گیت کردن `AAAA` روی IPv6 فیزیکی) با ارسال `RST` واقعی (`Abort()`) در صورت شکست؛ و حذف `ENOBUFS` از `shouldInvalidateRawFD`.

### پنل Menubar استاندارد macOS 12–26 و چرخهٔ حیات UI
- **`KeyableMenubarPanel` (`.nonactivatingPanel` `NSPanel`):** جایگزینی `NSPopover` برای حذف دزدیدن فوکوس و پرش Space؛ پشتیبانی از تایپ آنی در Quick Add، بستن با `Esc` (بدون نیاز به مجوز TCC)، کارکرد کامل `Cmd+A/C/V/X/Z`، تغییر ارتفاع پویا رو به پایین و حفظ `contentViewController` هنگام بستن.
- **استانداردهای macOS:** منوی برنامه‌ای `NSApp.mainMenu` (`App`/`Edit`/`Window`)، `setFrameAutosaveName` + `deminiaturize`، نمایش آیکون Dock فقط هنگام باز بودن پنجرهٔ اصلی در حالت `hiddenDock`، قفل تک‌نمونهٔ `flock()`، منوی راست‌کلیک روی `NSStatusItem`، آیکون‌های متمایز وضعیت، حذف `pfctl` هم‌زمان از باز شدن پنل، تلاش مجدد مبتنی بر وضعیت برای `autoEnableOnLaunch` و Disarm قطعی `1.5s` هنگام Quit (با context مستقل `10s` در دیمن و گزینهٔ اختیاری `keepDaemonOnQuit`).

## نصب و ارتقا (macOS 15 تا 26)

مجوز مدیر فقط **یک‌بار هنگام نصب** از طریق بستهٔ `DirectRoute-1.3.2.pkg` دریافت می‌شود. در ارتقا از `v1.0.x`/`v1.1.0`/`v1.2.x`/`v1.3.0`/`v1.3.1` اسکریپت `preinstall` ابتدا دیمن فعال را به‌صورت ایمن `disable` می‌کند تا هیچ مسیر یتیمی باقی نماند.

1. مقدار `SHA-256` بستهٔ `DirectRoute-1.3.2.pkg` را بررسی کنید:
   ```text
   a7954e8359ecbcba591e731b3b2bab05bb99423a5d5e9e6175abd5e83fec781f
   ```
2. به دلیل امضای محلی (`codesign --sign - --options runtime`)، برای نصب بدون خطای Gatekeeper در **macOS 15 تا 26**:
   ```sh
   xattr -d com.apple.quarantine DirectRoute-1.3.2.pkg
   sudo installer -pkg DirectRoute-1.3.2.pkg -target /
   open /Applications/DirectRoute.app
   ```
3. برای حذف کامل، از دکمهٔ **حذف برنامه** در خود اپ یا اجرای `./Uninstall.command` استفاده کنید.

## ساخت و آزمون

```sh
./build-pkg.sh
./tests/run_all.sh
sudo ./tests/verify_live_leaks.sh --modes "happ-tun happ-proxy openvpn amnezia"
```

> [!IMPORTANT]
> **مرز دقیق راستی‌آزمایی:** تمام آزمون‌های خودکار (shell lint، `go test -p 2 -race` روی هر ۹ پکیج Go شامل حالت `Real-IP` برای `ActionVPN`، پاک‌سازی `TypeHTTPS` با حفظ `alpn="h3,h2"`، تکه‌تکه‌کردن `RFC 791` برای `UDP`، `effectiveUTUNMTU`، تله‌متری حذف بی‌صدا، سقف `vpnDNSCache`، بازسازی `-ifscope` هم‌نام `utun`، رفع ددلاک `logWarnLocked`، قفل `probeInFlight` در `TunnelHealth`، `DeadVPNIP`، طبقه‌بندی `packet-tunnel` در `.appex`، کشف امن endpointهای VPN، اولویت DNS اپ‌های مستثنی روی UDP/53 و TCP/53، `SIGHUP`/PID file و هم‌زمانی RPC، آزمون‌های Swift `SwiftModelsTests` و `VPNConfigDiscoveryTests`، `swiftc -typecheck -warnings-as-errors`، `newsyslog -nvrf` و تأیید `CDHash` بستهٔ `DirectRoute-1.3.2.pkg` با مقدار `25f1da88dea349ffc771274d4cdfea9218b1f4d0`) در `./tests/run_all.sh` موفق بوده‌اند. آزمون زندهٔ `tcpdump` در `tests/verify_live_leaks.sh` نیازمند اجرای دستی با `sudo` است.

## مجوز (License)

Copyright 2026 arsam (`ar-sam`).

DirectRoute تحت مجوز [Apache License, Version 2.0](LICENSE) منتشر شده است. فهرست کتابخانه‌ها و اجزای متن‌باز شخص ثالث در فایل [NOTICE](NOTICE) درج شده است.
