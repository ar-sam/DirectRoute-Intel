# DirectRoute نسخهٔ ۱٫۱٫۰ برای مک اینتل (macOS 12+)

[English](README.md) · [گزارش بررسی فنی](AUDIT-fa.md) · [صفحهٔ انتشار](https://github.com/ar-sam/DirectRoute-Intel/releases/latest)

DirectRoute یک سامانهٔ بومی تفکیک ترافیک (Split-Tunneling) برای مک اینتل (`x86_64`، macOS 12.0 به بالا) است تا وب‌سایت‌ها و سرویس‌های انتخابی شما (مانند بانک‌ها، درگاه‌های پرداخت، سامانه‌های دولتی و سایت‌های داخلی) بدون نیاز به قطع VPN، به‌صورت خام از اینترنت اصلی عبور کنند و سایر ترافیک TCP، ‏UDP، ‏DNS، ‏QUIC و WebRTC به‌صورت امن داخل VPN فعال باقی بماند.

## بهینه‌سازی‌های مصرف منابع و معماری (نسخهٔ ۱٫۱٫۰)

- **بررسی هدفمند مالکیت سوکت و پایشگر `EVFILT_PROC`:** حذف طوفان `ScanSockets()` در مسیر بسته و جایگزینی با `dr_pid_owns_socket` (اعتبارسنجی‌شده با `pbi_start_tvsec`/`usec` ضد PID reuse)، باطل‌سازی فوری کش با `kqueue` `EVFILT_PROC`، بررسی `nat.Get` پیش از استعلام PID همراه با `policyEpoch` و کش منفی LRU (با ابطال اجباری روی `SYN`/`RST`).
- **پایش ۴-حالته در `netcontrol` و سخت‌سازی `PF`:** توقف کامل polling در `Standby`، حذف اسکن پراکسی در `Active TUN` (`TUN > Proxy`)، رد اجرای `pfctl -s Anchors` وقتی `PF` خاموش است، سریال‌سازی و backoff نمایی (`5s → 15s → 60s`) در `HandleDirectEPERM`، بررسی تک‌بار `+2s` پس از TUN-up و فراخوانی تک‌پاس `dr_list_processes()`.
- **اتصال پایدار Push در `AF_UNIX` و آزادسازی تنبل `DirectRoute.app`:** جایگزینی تایمر ۴ ثانیه‌ای و polling پس‌زمینهٔ `get_logs` با stream پایدار `subscribe_events` (احراز هویت یک‌باره با `CDHash`، تشخیص آنی `EOF`، backoff نمایی `0.5s → 5s` و ارسال مستقیم هشدار مسمومیت DNS داخل `DaemonStatus`). آزادسازی کامل `MainWindowView`/`PopoverView` هنگام بستن (با حفظ تب و فیلتر در `Store`)، کش `NSImage` منوبار و اجرای `NetworkDiscovery` فقط روی رویداد `NWPathMonitor` (`500ms`) یا باز شدن UI.
- **مسیر بستهٔ کم‌تخصیص و تنظیم GC:** حذف کپی اضافه پیش از gVisor (`buffer.MakeWithData`)، pool برای بافرهای `32 KiB` و headroom چهاربایتی `utun`، توقف تایمر janitor وقتی NAT خالی است، deduplication هشدارهای `no A record found` و تنظیم `debug.SetGCPercent(100)` (`GOMEMLIMIT=160 MiB`).

## ویژگی‌های کلیدی نسخهٔ ۱٫۰٫۲

- **تطبیق هوشمند دامنه و زیردامنه‌ها (نوع پیش‌فرض `domain`):** با وارد کردن نام دامنه (`myip.com`) یا پیست کردن هر نشانی کامل اینترنتی (`https://www.example.com/path?x=1`)، پیشوند `www.` و مسیر/پارامترها به‌طور خودکار مدیریت شده و **هم دامنهٔ اصلی و هم تمام زیردامنه‌های آن** مستقیم می‌شوند. همچنان امکان انتخاب حالت «فقط همین نام دقیق» (`=host` یا کلید درون برنامه)، زیردامنهٔ خالص (`*.`)، آدرس IP، ‏CIDR و قوانین مسدودسازی یا اجبار به VPN وجود دارد (`block` > `exact` > `domain`/`wildcard` > `ip`/`cidr` > پیش‌فرض `vpn` یا `block`).
- **بدون وابستگی به ترتیب روشن کردن و پایداری کامل Fake-IP:** فرقی ندارد ابتدا VPN را متصل کنید و سپس DirectRoute را روشن کنید، یا ابتدا DirectRoute را روشن بگذارید (`ArmedWaitingForVPN`) و بعداً VPN را وصل کنید. پایشگر رویدادمحور `PF_ROUTE` و `SCDynamicStore` بدون برخورد با مسیرهای خود `utun` تفکیک را پایدار نگه می‌دارد و هنگام قطع VPN مسیرهای جذب را فوراً آزاد می‌کند.
- **عدم اختلال در سایر برنامه‌ها و نشست‌های باز:**
  - مسیرهای `-ifscope` سیستم (متعلق به `configd`) هنگام فعال‌سازی و غیرفعال‌سازی دست‌نخورده باقی می‌مانند.
  - پردازش‌های دیمن VPN و پراکسی (`Tunnel`، `OpenVPN Connect`، `openvpn`، `ovpnagent`، `ovpnhelper`، `amneziawg-go`، `wireguard-go`، `xray`، `sing-box`، `clash`، `mihomo`، `racoon`، `nesessionmanager`) در هر دو حالت TUN و Proxy شناسایی و مستثنا می‌شوند.
  - اتصال‌های بازِ سایر برنامه‌ها (`AntiGravity`، `SSH`، دانلودها و سوکت‌های بیرونی VPN) بدون ریست‌شدن و بدون تغییر از طریق `SOCK_RAW` (`IP_HDRINCL` + `IP_BOUND_IF`) عبور می‌کنند.
  - برای اینکه تب‌های از پیش باز مرورگرها (`Chrome`، `Safari`، `WebKit`/`com.apple.WebKi`، `Firefox`، `Brave`، `Arc`، `Edge`، `Opera`) بدون نیاز به بستن مرورگر به مسیر جدید بروند، سوکت‌های وب `80`/`443` (هم TCP و هم HTTP/3 QUIC) که روی IP تونل VPN باز مانده‌اند به‌همراه تخلیهٔ جریان‌های تغییریافته و پاک‌سازی کش DNS به‌صورت تمیز بازنشانی می‌شوند.
- **Fake-IP یکپارچه، DNS سریع فیزیکی و مقابلهٔ سختگیرانه با مسمومیت DNS:**
  - هر دو مسیر `direct` و `vpn` پاسخ `Fake-IP` (`TTL=1s`) دریافت می‌کنند و پرس‌وجوهای `AAAA` (در نبود IPv6 فیزیکی) و `HTTPS` (نوع ۶۵ / `ech`) سرکوب می‌شوند تا ECH مرورگر نتواند سایت‌های مستقیم را دوباره به VPN برگرداند.
  - تفکیک نام برای مقصدهای مستقیم از Circuit Breaker موازی DoH/DoT (`200ms` هد-استارت و خنک‌سازی `120s` در صورت انسداد) همراه با fallback سریع به DNS فیزیکی (`UDP/53`) و کش داخلی (`30s–300s`) استفاده می‌کند.
  - پاسخ‌های جعلی فیلترینگ/مسموم‌شدهٔ ISP (مانند `10.10.34.x` یا رنج‌های خصوصی) با `ErrDNSSinkholed` رد و در رابط کاربری هشدار داده می‌شوند و هرگز مخفیانه به VPN برنمی‌گردند.
- **پایداری خروجی VPN، کشف DNS اوپن‌وی‌پی‌ان و Happy Eyeballs v2 (نسخهٔ ۱٫۰٫۲):**
  - علاوه بر کلیدهای `State:/.../DNS`، DNSهای تزریق‌شده در `Setup:/Network/Service/*/DNS` (مانند `MacDNSAction` در `OpenVPN Connect`) را نیز به‌طور خودکار شناسایی می‌کند.
  - تفکیک نام روی مسیر VPN با پرس‌وجوی موازی بین چند سرور، کش با TTL/Stale-Fallback، جلوگیری از درخواست تکراری، تلاش مجدد UDP همراه با Fallback روی `TCP/53` و ادغام رکوردهای A انجام می‌شود تا مقصدهایی مانند `oauth2.googleapis.com` یا `antigravity.google` روی سرورهای VPN دارای اتلاف بسته هم پایدار بمانند.
  - برقراری اتصال TCP خروجی VPN با الگوریتم Happy Eyeballs v2 (موازی‌سازی با تاخیر `250ms` بین IPهای متمایز و تلاش مجدد با سوکت تازه در حالت تک‌IP) انجام می‌شود و Handshake سه‌مرحله‌ای gVisor برای جریان‌های Fake-IP تا پیش از اتصال موفق مقصد به تعویق می‌افتد تا خطای اتصال منجر به ریست شدن ناگهانی TLS (`connection reset by peer`) نشود.
- **راه‌اندازی در لاگین، روشن‌شدن خودکار و خروج امن:**
  - **اجرای خودکار در لاگین (`Launch at Login`):** مدیریت `~/Library/LaunchAgents/co.directroute.ui.plist` با آرگومان `--launched-at-login` برای اجرای بی‌صدا در نوار منو (سازگار با macOS 12–26 و بدون حساسیت به تغییر `CDHash`).
  - **فعال‌سازی خودکار هنگام اجرا/لاگین (`Auto-Enable on Launch`):** گزینهٔ مستقل برای روشن‌شدن خودکار DirectRoute هم‌زمان با اجرای برنامه (در صورت نبود VPN در وضعیت آمادهٔ انتظار می‌ماند).
  - **خاموش‌سازی امن هنگام خروج (`Quit`):** بستن کامل برنامه، تفکیک مسیر را حداکثر ظرف ۲ ثانیه به‌صورت خودکار خاموش می‌کند تا هیچ مسیریابی پنهانی بدون آیکون نوار منو باقی نماند.

## معماری نسخهٔ ۱٫۰٫۰

در نسخهٔ ۱٫۰٫۰، درگاه PAC/SOCKS5 قدیمی (`engine.c`) به‌طور کامل حذف شده و معماری سه‌جزئی زیر جایگزین آن شده است:

- **`DirectRoute.app`** (`/Applications/DirectRoute.app` با شناسهٔ `co.directroute.v3`): رابط کاربری بومی SwiftUI و AppKit بدون دسترسی `root` (`source/*.swift`). تنظیمات را در `~/Library/Application Support/DirectRoute3/settings.json` (اسکیمای نسخهٔ ۳ با مهاجرت خودکار از ۰٫۶٫۰/۱/۲ و تبدیل هوشمند قوانین به `domain`) ذخیره می‌کند و از طریق سوکت `/var/run/co.directroute/control.sock` (NDJSON، سقف فریم ۱ مگابایت) به سرویس پس‌زمینه متصل می‌شود. دارای ابزار `EgressVerifier` و پشتیبانی کامل از چیدمان دوزبانهٔ RTL/LTR است.
- **`co.directroute.daemon`** (`/Library/PrivilegedHelperTools/co.directroute.daemon`، نوشته شده با Go و پشتهٔ gVisor): تحت مدیریت `launchd` (`/Library/LaunchDaemons/co.directroute.daemon.plist`). کلاینت رابط کاربری را با `LOCAL_PEERTOKEN` + `csops_audittoken` (`CS_VALID | CS_RUNTIME`، `!CS_DEBUGGED`، EUID کاربر فعال یا `root`، و تطابق ۲۰ بایتی `main.pinnedAppCDHash`) احراز می‌کند و در نبود `CDHash` معتبر fail-closed متوقف می‌شود. رابط `utun*` (`MTU 1400`)، مسیرهای چهارربعی (`0/2..192/2` و `::/2..c000::/2`)، زیرشبکهٔ Fake-IP غیرمتداخل، DNS فانی `SCDynamicStore`، هماهنگی با انکر PF (`dr_bypass`) و پاک‌سازی بازمانده‌ها (`StartupOrphanSweep` / `--cleanup`) را مدیریت می‌کند.
- **`direct-egress`** (`/Library/PrivilegedHelperTools/direct-egress`، زبان C11): زیرپردازشی است که با کاربر غیرممتاز `_directroute_direct` اجرا می‌شود، سوکت‌های TCP/UDP/ICMP مقید به رابط فیزیکی (`IP_BOUND_IF` / `IPV6_BOUND_IF`) می‌سازد و توصیف‌گرها را از طریق `SCM_RIGHTS` برمی‌گرداند.

## VPNهای پشتیبانی‌شده

- **Happ** (هر دو حالت TUN با پرهیز از تداخل `198.18.0.0/15` و Proxy روی `10808`/`10820`)
- **OpenVPN Connect** (`utun*`)
- **AmneziaVPN** (`utun*` و سازگاری با انکر PF در حالت Kill-Switch)
- **WireGuard**، **IKEv2** (`ipsec*`) و سایر تونل‌ها و پراکسی‌های محلی (`10809`، `7890`)

> [!NOTE]
> در صورت فعال بودن فایروال‌هایی مانند `Little Snitch`، در راهنمای داخل برنامه دسترسی خروجی را برای `direct-egress` و `co.directroute.daemon` مجاز کنید.

## نصب و نکتهٔ Gatekeeper در macOS 15 تا 26

مجوز مدیر فقط **یک‌بار هنگام نصب** از طریق بستهٔ `DirectRoute-1.0.1.pkg` دریافت می‌شود و استفادهٔ روزمره نیاز به رمز عبور ندارد.

1. مقدار `SHA-256` بستهٔ `DirectRoute-1.0.1.pkg` را بررسی کنید:
   ```text
   b72685a7827371af2c7cb2fe944efd0f9d5b7defd974747e86e337a464c8469c
   ```
2. به دلیل استفاده از امضای محلی (`codesign --sign - --options runtime`) و نبود Notarization اپل، در **macOS 15 تا 26** ممکن است Gatekeeper اجرای مستقیم فایل دانلودشده را مسدود کند. برای نصب مطمئن، قرنطینه را حذف و از ترمینال نصب کنید (یا در **System Settings → Privacy & Security** گزینهٔ **Open Anyway** را بزنید):
   ```sh
   xattr -d com.apple.quarantine DirectRoute-1.0.1.pkg
   sudo installer -pkg DirectRoute-1.0.1.pkg -target /
   open /Applications/DirectRoute.app
   ```
3. برای حذف کامل، از دکمهٔ **حذف برنامه** در خود اپ یا اجرای `./Uninstall.command` استفاده کنید.

## ساخت و آزمون

- **ساخت بستهٔ نصبی:**
  ```sh
  ./build-pkg.sh
  ```
- **اجرای آزمون‌های خودکار (بدون نیاز به `root`):** شامل `go test -race`، آزمون مدل‌ها و مهاجرت Swift (`tests/test_swift_models.swift`)، بررسی نحو اسکریپت‌ها و تطابق `CDHash` بستهٔ `.pkg` (`tests/test_pkg_verify.py`):
  ```sh
  ./tests/run_all.sh
  ```
- **آزمون زندهٔ نشت با `tcpdump` و بازیابی کرش (نیازمند `sudo`):**
  ```sh
  sudo ./tests/verify_live_leaks.sh --modes "happ-tun happ-proxy openvpn amnezia"
  ```

> [!IMPORTANT]
> **مرز دقیق راستی‌آزمایی:** تمام آزمون‌های خودکار ساخت، واحد، `-race` و راستی‌آزمایی `.pkg` در `./tests/run_all.sh` و همچنین بررسی‌های زندهٔ غیرروت در حضور `OpenVPN Connect` (تفکیک IP مستقیم/VPN، پایداری DNS بدون جابه‌جایی، مسدودسازی DoH و عدم اختلال در `AntiGravity`) با موفقیت تأیید شده‌اند. آزمون‌های ضبط بستهٔ `sudo`/`tcpdump` در `tests/verify_live_leaks.sh` نیازمند اجرای دستی با دسترسی `root` روی میزبان همراه با VPNهای فعال هستند.
