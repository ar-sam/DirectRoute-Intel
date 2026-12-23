# DirectRoute نسخهٔ ۱٫۲٫۱ برای مک اینتل (macOS 12+)

[English](README.md) · [گزارش بررسی فنی](AUDIT-fa.md) · [صفحهٔ انتشار](https://github.com/ar-sam/DirectRoute-Intel/releases/latest)

DirectRoute یک سامانهٔ بومی تفکیک ترافیک (Split-Tunneling) برای مک اینتل (`x86_64`، macOS 12.0 به بالا) است تا وب‌سایت‌ها و سرویس‌های انتخابی شما (مانند بانک‌ها، درگاه‌های پرداخت، سامانه‌های دولتی و سایت‌های داخلی) بدون نیاز به قطع VPN، به‌صورت خام از اینترنت اصلی عبور کنند و سایر ترافیک TCP، ‏UDP، ‏DNS، ‏QUIC و WebRTC به‌صورت امن داخل VPN فعال باقی بماند.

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

مجوز مدیر فقط **یک‌بار هنگام نصب** از طریق بستهٔ `DirectRoute-1.2.1.pkg` دریافت می‌شود. در ارتقا از `v1.0.x`/`v1.1.0`/`v1.2.0` اسکریپت `preinstall` ابتدا دیمن فعال را به‌صورت ایمن `disable` می‌کند تا هیچ مسیر یتیمی باقی نماند.

1. مقدار `SHA-256` بستهٔ `DirectRoute-1.2.1.pkg` را بررسی کنید:
   ```text
   cb360074f4350104603407ca0c569add9ad2823b6bbf16ec2524f322a2fa02ff
   ```
2. به دلیل امضای محلی (`codesign --sign - --options runtime`)، برای نصب بدون خطای Gatekeeper در **macOS 15 تا 26**:
   ```sh
   xattr -d com.apple.quarantine DirectRoute-1.2.1.pkg
   sudo installer -pkg DirectRoute-1.2.1.pkg -target /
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
> **مرز دقیق راستی‌آزمایی:** تمام آزمون‌های خودکار (shell lint، `go test -p 2 -race` روی هر ۹ پکیج Go شامل `Hook B1`/`B2`، تست طوفان `AF_ROUTE`، Watchdog و `pause_kill_switch`، تست استرس نشت FD برای `OP_CANCEL`، انتخاب چند-`utun`، epochهای متعامد، `StateRetrying`، `ENOBUFS` و Split Direct DNS، آزمون‌های Swift مهاجرت `v1/v2/v3 → v4` و `VPNConfigDiscoveryTests` (`T-05`) و تأیید `CDHash` بستهٔ `DirectRoute-1.2.1.pkg` با مقدار `d0fc1153852faac426172215dffe5443e12d4314`) در `./tests/run_all.sh` موفق بوده‌اند. آزمون زندهٔ `tcpdump` در `tests/verify_live_leaks.sh` نیازمند اجرای دستی با `sudo` است.
