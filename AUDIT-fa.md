# گزارش ممیزی، رفع اشکال و بازطراحی DirectRoute نسخهٔ ۱٫۰٫۱ (۱۸ دسامبر ۲۰۲۶)

این گزارش وضعیت معماری **DirectRoute v1.0.1**، تمام اصلاحات امنیتی و شبکه‌ای انجام‌شده پس از بازنگری نسخهٔ ۰٫۶٫۰ و آزمایش‌های زنده با **Happ** و **OpenVPN Connect** روی `macOS 26.7.1 x86_64`، و تفکیک دقیق میان **آزمون‌های تأییدشده** و **آزمون‌های نیازمند `sudo` / `tcpdump`** را مستند می‌کند.

## ۱. تغییر معماری از ۰٫۶٫۰ به ۱٫۰٫۰

در نسخهٔ ۰٫۶٫۰ (`engine.c`)، تفکیک مسیر فقط از طریق PAC و پراکسی محلی SOCKS5 انجام می‌شد و ترافیک غیرمرورگر، UDP، QUIC، WebRTC و برنامه‌های بی‌تفاوت به پراکسی سیستم پوشش داده نمی‌شدند. در نسخهٔ ۱٫۰٫۰ فایل‌های `engine.c` و `route-helper.c` حذف و معماری زیر پیاده‌سازی شد:

| جزء | مسیر نصب / کد | نقش و مرز امنیتی |
|---|---|---|
| `DirectRoute.app` | `/Applications/DirectRoute.app` (`source/*.swift`) | رابط کاربری SwiftUI/AppKit بدون دسترسی `root`؛ ذخیرهٔ تنظیمات کاربری با مجوز `0700`/`0600` (اسکیمای نسخهٔ ۳ با مهاجرت خودکار از ۰٫۶٫۰/۱/۲)؛ مدیریت لاگین (`co.directroute.ui.plist`) و خاموش‌سازی امن هنگام `Quit` |
| `co.directroute.daemon` | `/Library/PrivilegedHelperTools/co.directroute.daemon` (`daemon/`) | سرویس `LaunchDaemon` با سقف حافظهٔ `160 MiB` و `GC=50`؛ احراز هویت IPC با `LOCAL_PEERTOKEN` + `csops_audittoken` (`CS_VALID \| CS_RUNTIME`، `!CS_DEBUGGED`، تطابق ۲۰ بایتی `main.pinnedAppCDHash`)؛ پشتهٔ gVisor روی `utun*` (`MTU 1400`) |
| `direct-egress` | `/Library/PrivilegedHelperTools/direct-egress` (`daemon/egress/direct_egress.c`) | زیرپردازش C11 تحت کاربر غیرممتاز `_directroute_direct` برای ایجاد سوکت‌های TCP/UDP/ICMP مقید به رابط فیزیکی (`IP_BOUND_IF` / `IPV6_BOUND_IF`) و انتقال توصیف‌گر با `SCM_RIGHTS` |

## ۲. یافته‌های ممیزی فنی، آزمایش زنده و اصلاحات اعمال‌شده در ۱٫۰٫۰

1. **پرهیز از حلقهٔ مسیریابی و حفظ مسیرهای `-ifscope` سیستم (`netcontrol/routes.go`):**
   عملیات `ConfigureUTUN` و `InstallCaptureRoutes` به‌صورت idempotent پیاده‌سازی و رویدادهای `PF_ROUTE` پس از تغییرات داخلی تا `250ms` سرکوب شدند. همچنین `EnsureIfScopeRoutes` پیش از دست‌کاری جدول، وجود `default -ifscope` از پیش موجود `configd` را بررسی می‌کند تا `FlushAll()` هرگز مسیر سیستم (`en0`) را پاک نکند.
2. **حفاظت کامل از تونل VPN و برنامه‌های غیرمرتبط (`proc.go`، `discover.go`، `raw_darwin.go`، `stack.go`):**
   - کشف PID تمام دیمن‌های VPN/پراکسی (`Tunnel`، `openvpn`، `ovpnagent`، `amneziawg-go`، `wireguard-go`، `xray`، `sing-box`، `clash`، `mihomo`، `racoon`، `nesessionmanager`) در هر دو حالت TUN و Proxy فعال شد و آلودگی مسیرهای `/32` در حالت TUN حذف و اسکن `/32` محدود به Proxy-Mode با ذخیرهٔ ردیابی‌شده در `managed_exempts.json` گردید.
   - تزریق کورکورانهٔ `TCP RST` روی تمام جریان‌های از پیش باز با عبور خام `SOCK_RAW` (`IP_HDRINCL` با تبدیل `ip_len`/`ip_off` به ترتیب بایت میزبان Darwin) جایگزین شد تا `AntiGravity`، `Happ`، `SSH` و دانلودها هیچ قطعی نداشته باشند؛ `TCP RST` و تخلیهٔ جریان‌ها (`EvictChangedFlows` + `PopulateResetTargets`) تنها به‌صورت جراحی برای مرورگرهای منطبق با قوانین مستقیم انجام می‌شود.
3. **Fake-IP یکپارچه، رفع باگ ECH/QUIC و DNS سریع فیزیکی (`dns/dns.go`، `router/stack.go`):**
   - هر دو مسیر `ActionDirect` و `ActionVPN` پاسخ `Fake-IP` (`TTL=1s`) می‌گیرند و رکوردهای `AAAA` (در نبود IPv6 فیزیکی) و `HTTPS` (Type 65 / `ech`) سرکوب می‌شوند تا ECH باعث بازگشت سایت‌های مستقیم به VPN نشود.
   - `PhysicalDoHResolver` به Circuit Breaker (`200ms` هد-استارت، خنک‌سازی `120s`)، کش داخلی `A` و تشخیص پاسخ‌های مسموم‌شده (`ErrDNSSinkholed` بدون fallback مخفی به VPN) مجهز شد. تمام ترافیک `UDP/53` و `TCP/53` روی `utun_dr` با حفظ `srcIP` رهگیری و برای `ActionVPN` از DNS واقعی سرویس VPN (`VPNDNSServers`) و شماره‌گیری چندآدرسه (`resolveVPNAs` + `dialTCPVPNCandidates`) استفاده می‌شود.
4. **استقلال از ترتیب روشن کردن و ارتقای قوانین دامنه (`manager.go`، `shim.c`، `Models.swift`، `policy.go`):**
   - شنودگر `SCDynamicStore` (`netwatch.go`) به `PF_ROUTE` اضافه شد و `ifaceSnapHasRoutableTunnel` همراه با پنجرهٔ تثبیت `500ms` (حداکثر `3s`) حالت `VPN -> DirectRoute` و `DirectRoute -> VPN` را یکسان پشتیبانی می‌کند.
   - نوع پیش‌فرض `domain` (`KindDomain` / `RuleKind.domain`) برای تطبیق خودکار دامنه و زیردامنه‌ها (`www.`) به‌همراه مهاجرت خودکار اسکیمای ۳ و ارتقای اسکریپت‌های نصب (`preinstall`/`postinstall` با انتظار برای خروج آسنکرون `launchd` و تلاش مجدد `launchctl bootstrap`) تکمیل شد.

5. **رفع چرخهٔ خودبرخورد Fake-IP و هم‌سازی کامل با OpenVPN Connect در ۱٫۰٫۱ (`discover.go`، `fakeip.go`، `routes.go`، `main.go`، `manager.go`، `proc.go`، `stack.go`، `logbuf.go`):**
   - حذف مسیرهای متعلق به خود `ownUTUN` از حلقهٔ `v4Routes` و `SelectNonCollidingSubnetIgnoring` تا Fake-IP هرگز با خودش برخورد نکند و طوفان `198.19 ↔ 100.65` و `FlushSystemDNSCache` برای همیشه متوقف شود.
   - اجرای `ConfigureUTUN` پیش از `dnsSrv.Start`، پوشش `FlushSystemDNSCache` در `MarkSelfDNSMutation`، و محدودسازی `fromSC` در `StateArmed` فقط به زمان تغییر واقعی هدف‌ها (`snapshotTargetsChanged`).
   - نگهداری پول‌های قبلی (`gracePools`) و مسدودسازی Fake-IPهای یتیم، شناسایی پردازش‌های `OpenVPN Connect` و `ovpnhelper` و نام ۱۵ کاراکتری `com.apple.WebKi`، و بازنشانی نشست‌های باز TCP/QUIC مرورگرها روی `VPNIP` (با عبور کامل `AntiGravity` و `OpenVPN Connect`).

## ۳. وضعیت دقیق راستی‌آزمایی

### الف) موارد تأییدشده در محیط ساخت، آزمون خودکار و تست زندهٔ غیرروت (`./tests/run_all.sh` + OpenVPN Connect)

- **هستهٔ Go (`daemon/`):** اجرای `GOTOOLCHAIN=local CGO_ENABLED=1 MACOSX_DEPLOYMENT_TARGET=12.0 go test -race -count=1 ./...` روی تمام ۹ بستهٔ تست‌پذیر (`cmd/directrouted`، `internal/darwin`، `internal/dns`، `internal/egress`، `internal/ipc`، `internal/netcontrol`، `internal/policy`، `internal/router`، `internal/sni`) — **همه PASS**.
- **کامپایل C11 و Swift:** کامپایل `daemon/egress/direct_egress.c` با `-Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2` و `source/*.swift` با `-warnings-as-errors` (`x86_64-apple-macos12.0`)؛ اجرای `tests/test_swift_models.swift` (`SwiftModelsTests: ALL PASS`).
- **بسته‌بندی و `CDHash` (`tests/test_pkg_verify.py`):** بازکردن `DirectRoute-1.0.1.pkg` (`SHA-256: b72685a7827371af2c7cb2fe944efd0f9d5b7defd974747e86e337a464c8469c`)، تطابق `CDHash` اپ (`e93a23eef7678ed06e57ff50d2a5e503110992b9`) با `main.pinnedAppCDHash` در `co.directroute.daemon`، تأیید `codesign --verify --deep --strict`، بررسی وابستگی‌های سیستمی با `otool -L`، `plutil -lint` و `bash -n` — **OK**.
- **راستی‌آزمایی زنده روی `OpenVPN Connect` (`utun11`):** پایداری کامل DNS روی `198.19.0.1` بدون جابه‌جایی، خروج مستقیم سایت‌های هدف و زیردامنه‌ها (`37.148.72.254`) و عبور سایر مقصدها (`15.204.156.222`)، مسدودسازی `DoH` (`1.1.1.1:443`) و سلامت سوکت‌های `AntiGravity` (`language_server`) و `OpenVPN Connect`.

### ب) موارد نیازمند اجرای دستی زنده با `sudo` / `tcpdump` (`tests/verify_live_leaks.sh`)

آزمون‌های ضبط هم‌زمان `tcpdump -w` برای ماتریس کامل VPNها (**Happ TUN**، **Happ Proxy**، **OpenVPN**، **AmneziaVPN**)، نشت IPv6، DNS/DoH، QUIC/HTTP3، WebRTC STUN و تست بازیابی `kill -9` در `tests/verify_live_leaks.sh` پیاده‌سازی شده‌اند و پس از نصب بسته با اجرای `sudo ./tests/verify_live_leaks.sh` روی میزبان هدف قابل اجرا و ثبت هستند.
