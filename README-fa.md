# DirectRoute نسخه 1.5.2 برای مک اینتل (macOS 12+)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

[English](README.md) · [گزارش بررسی فنی](AUDIT-fa.md) · [صفحه انتشار](https://github.com/ar-sam/DirectRoute-Intel/releases/latest) · [مجوز](LICENSE)

DirectRoute یک سامانه بومی تفکیک ترافیک (Split-Tunneling) برای مک اینتل (`x86_64`، macOS 12.0 به بالا) است تا وب‌سایت‌ها، سرویس‌ها و اپلیکیشن‌های انتخابی شما (مانند بانک‌ها، درگاه‌های پرداخت، سامانه‌های دولتی و سایت‌های داخلی) بدون نیاز به قطع VPN، به‌صورت مستقیم از اینترنت اصلی عبور کنند و سایر ترافیک TCP، UDP، DNS، QUIC و WebRTC به‌صورت امن داخل VPN فعال باقی بماند.

## تغییرات نسخه 1.5.2 (بستن نشت DNS در `ReconnectPause`، اعتبارسنجی Question در UDP و رفع لاگ خالی)

- **بستن نشت DNS خام برای دامنه‌های لیست‌نشده در `ReconnectPause` (`dns/dns.go`):** `handleReconnectPausePassThrough` اکنون برای دامنه‌های لیست‌نشده، `s.policy == nil` و `ActionVPN`/`ActionBlock` حالت `policy.DNSModeEncrypted` را اجباری می‌کند (بازگشت `SERVFAIL` در نبود DoH/DoT). همچنین `allowPhysicalDHCPFallback` هنگام وجود policy فقط برای `policy.ActionDirect` صریح مجاز است (default-deny).
- **سخت‌سازی `queryUDP` و افزودن bogonهای جدید (`dns/dns.go`):** بررسی مطابقت بخش Question پاسخ (QNAME بدون نقطه پایانی و حساسیت به حروف، QTYPE و QCLASS) در کنار TXID و IP مبدأ؛ fail-closed شدن `matchesExpectedAddr` روی آدرس‌های `nil`/نامعتبر/غیر-`*net.UDPAddr`/typed-nil؛ افزودن `192.0.0.0/24`، `100::/64` و `2001:db8::/32` و حذف پیشوند تکراری `[WARN]`.
- **مدیریت تمیز Fake-IP بدون دامنه (`router/stack.go`):** بازگرداندن خطای روشن `unmapped fake-ip (no domain/SNI)` به‌جای ثبت لاگ خالی `vpn dns resolve failed for :` هنگام re-arm شدن `utun`.

## تغییرات نسخه 1.5.1 (مقاومت DNS مستقیم در قطعی اینترنت ایران و جداسازی `198.19/16` از Happ)

- **Fallback محدود و امن به DHCP DNS فیزیکی برای `ActionDirect` + `dnsMode: "auto"` (`dns/dns.go`):** هنگام مسدودشدن DoH/DoT بین‌المللی (`853`/`443`) در قطعی اینترنت ایران (یا بازبودن هر دو breaker)، فقط قوانین `ActionDirect` با `dnsMode: "auto"` به DHCP DNS فیزیکی روی `en0` (بودجه `1500ms`) برمی‌گردند؛ همراه با فیلتر سختگیرانه `IsSinkholedOrBogonIP` (`ip.Unmap()` و رد کل پاسخ در صورت آلوده‌بودن حتی 1 رکورد در `10.10.34.0/24`، RFC 1918، `100.64.0.0/10`، `198.18.0.0/15`، TEST-NETها و IPv6 غیرعمومی)، اعتبارسنجی TXID و IP مبدأ در `queryUDP`، سقف TTL `[5s, 60s]`، provenance در کش (`fallback bool` بدون بازنویسی رکورد رمزنگاری‌شده و پاک‌سازی هنگام بازیابی breaker) و لاگ `[WARN]` محدودشده (`1/60s`). هرگز برای `dnsMode: "encrypted"`، `ActionVPN`، `ActionBlock`، `ErrDNSSinkholed` یا `NXDOMAIN`/`NOERROR`/`NODATA` واقعی fallback انجام نمی‌شود.
- **جداسازی کامل محدوده Fake-IP از Happ (`router/stack.go`):** `isCandidateFakePoolVPNRange` اکنون `r.pool.Prefix()` و `r.gracePools` را صراحتاً مستثنی می‌کند تا آی‌پی‌های منقضی‌شده DirectRoute در `198.19.0.0/16` هیچ‌گاه به‌عنوان Fake-IP اپلیکیشن Happ (`198.18.0.0/15`) تلقی نشوند.

## تغییرات نسخه 1.5.0 (Fail-Closed مبتنی بر PF، دروازه DNS محلی و رفع قفل اتصال مجدد VPN)

- **Fail-Closed مبتنی بر PF و جداسازی صفحه فیزیکی (`netcontrol/pf.go`، `netcontrol/manager.go`):** با حذف مسیرهای `/2` هنگام قطع VPN، مسیر پیش‌فرض فیزیکی بازگردانده می‌شود تا `ovpnagent` و کلاینت‌های VPN قفل نشوند و حفاظت در قالب anchor اتمیک `co.directroute/policy` زیر بلوک `# BEGIN/END co.directroute` در `/etc/pf.conf` (بدون `load anchor`) اعمال می‌گردد. توکن `pfctl -E` با `flock(2)` نگهداری می‌شود و فقط در `Disable`/حذف برنامه با `-X` آزاد می‌شود (هرگز `pfctl -d` اجرا نمی‌شود). `Shutdown` هر 4 جدول PF، `co.directroute/policy` و `dr_bypass` قدیمی را پاک‌سازی می‌کند.
- **`ReconnectPause` 60 ثانیه‌ای با انقضای wall-clock در sleep/wake (`manager.go`، `pf.go`):** جایگزینی teardown کامل در `pause_kill_switch` با `PolicyModeReconnectPause` (حفظ anchor و توکن، قرارگیری `<vpn_bypass_ips>` و `<vpn_bypass_cdn>` بالاتر از `dr_reconnect_pause` و لغو خودکار به محض وصل‌شدن VPN). در صورت خطای `ApplyPolicy(reconnect_pause)` مسیرهای capture حذف نمی‌شوند؛ ددلاین بدون بخش monotonic ذخیره می‌شود تا sleep سیستم تایمر را متوقف نکند، epochهای کهنه نادیده گرفته می‌شوند و در خروج با `pfctl -k label -k dr_reconnect_pause` حالت‌های PF پاک می‌شوند.
- **دروازه DNS محلی L7 و قرنطینه CDN مشترک (`dns/vpn_bypass.go`، `dns/dns.go`، `router/stack.go`):** مسدودسازی خروجی UDP/TCP پورت‌های `53`/`853` در PF (`dr_dns_block` روی رابط فیزیکی در `Armed` و روی `! lo0` در `FailClosed` تا `utun` کهنه باعث نشت DNS نشود). درج هم‌زمان آی‌پی در `<vpn_bypass_ips>` / `<vpn_bypass_cdn>` / `<vpn_bypass_pinned>` پیش از پاسخ DNS، محدودیت TTL (`5..15s` در Fail-Closed و `1..5s` در ReconnectPause)، رد bogon/RFC1918/`10.10.34.0/24`/`FakeDNSIP`، حذف تکه‌های غیرابتدایی IPv4 در `FailClosedDropNonDNS` و breaker حالت‌دار `BypassDoHBreaker` (`60s -> 300s -> 900s`).
- **کش پایدار اعتبارسنجی‌شده، تشخیص توقف منفعل و سخت‌سازی `direct-egress` (`cmd/directrouted/main.go`، `darwin/shim.c`، `egress/client.go`، `source/`):** ذخیره اتمیک دامنه‌های کشف‌شده توسط UI در `/Library/Application Support/DirectRoute3/discovered_bypass.json` (`0600` در پوشه `0700`)، جایگزینی پروب‌های مخرب با شمارنده 64 بیتی `NET_RT_IFLIST2` برای نمایش برچسب `VPN Stalled`، پین‌کردن آی‌پی‌های `/32` تونل فعال (`DiscoverTUNOuterPeerIPs`)، همگام‌سازی `CustomDoHBootstrapIP` با `<doh_pinned_ips>` و fail-closed در `egress/client.go` در صورت نبود `_directroute_direct` یا UID/GID برابر `0` (با حذف گروه‌های تکمیلی).

## تغییرات نسخه 1.4.1 (Hotfix: رفع کرش `SIGILL` روی CIDRهای غیرمضرب 8)

- **رفع کرش فوری هنگام کلیک روی «روشن کردن» (`RuleCompiler.swift`):** عبارت `UInt8(0xFF << (8 - remBits))` (که روی `Int` شیفت می‌داد و برای CIDRهایی مثل `172.16.0.0/12`، `/20`، `/25`، `/31`، `/60`، `/65` و `/127` خطای `SIGILL` می‌داد) در هر دو تابع `ParsedIPPrefix.contains` و `maskBytes` به `let mask: UInt8 = 0xFF << (8 - remBits)` اصلاح شد و تست رگرسیون `testNonOctetAlignedCIDRs()` اضافه گردید. این نسخه جایگزین `v1.4.0` است.

## تغییرات کلیدی نسخه 1.4.0 (کشف خودکار وابستگی‌ها، گراف نسخه 6، سقف 2048 قانون و رفع اختلال `strictUnlisted`)

- **کشف ترکیبی دومرحله‌ای وابستگی‌های وب‌سایت (`StaticScanner.swift`، `egress/probe.go`، `capture/session.go`، `DiscoveryReviewSheet.swift`):**
  - **مرحله 1 (پیش‌اسکن ایستای منابع):** استخراج دامنه‌های منابع اجرایی (`script`، `link`، `img`، `source`، `video`، `audio`، `iframe`، `object`، `style` و CSS `@import`/`url(...)`) با `/usr/lib/libxml2.2.dylib` (`HTML_PARSE_NONET`) و lexer خطی O(N) بدون اجرای JS و با نادیده‌گرفتن `<a href>` و `form[action]`. مسیر پیش‌فرض از اتصال فعال با خواندن جریانی (`session.bytes(for:)`، لغو صریح `task.cancel()` و `timeoutIntervalForResource`) و گزینه صریح «بررسی با اینترنت مستقیم» (`probe_direct_url` / `probe_direct_same_host_css`) همراه با هشدار نشت ISP، فیلتر کامل SSRF، سقف `2 MiB` پیش از decompression و `384 KiB`/`128 KiB` پس از آن، پاک‌سازی UTF-8، بودجه JSON `768 KiB`، پشتیبانی `zlib` و fallback DNS در حالت Standby.
  - **مرحله 2 (ثبت زنده اتصال‌ها):** RPCهای `start_capture` / `poll_capture` / `stop_capture` (پنجره پیش‌فرض `60s`، تفریق نویز `5–8s`، سقف `512` دامنه، هشدار ECH/DoH، بررسی `session_id` و watchdog یک‌ثانیه‌ای). لایه موقت `tempApexDirect` فقط در RAM با توکن CAS یکنواخت که پس از اولویت‌های 1 تا 5 بررسی می‌شود تا هرگز بر `ActionBlock` یا `ActionVPN` صریح غلبه نکند؛ جداسازی تنظیم `strictKillSwitch` از وضعیت فعال‌بودن kill-switch تا ثبت منفعل روی VPN سالم متوقف نشود.
- **گراف والد/فرزند `schemaVersion = 6` و به‌روزرسانی قوانین قدیمی (`Models.swift`، `RuleGraphValidator.swift`، `RuleCompiler.swift`، `OfflineRuleAuditor.swift`، `BatchScanner.swift`):** مهاجرت اتمیک `v5 -> v6` با پشتیبان `settings.v5.backup.json` (`fsync` + rename)، ردیابی چندبه‌چند بدون چرخه با کامپایل تخت برای دیمن، پاک‌سازی `sourceURL` به `scheme://host/path`، `PSLResolver` (+ پسوندهای خصوصی ایران مثل `arvanstorage.ir`)، `DomainClassifier` پنج‌سطحی (تفکیک `rtlcdn.com` اختصاصی از CDN مشترک)، ممیزی آفلاین بدون اینترنت (فقط روی `.direct`) و اسکن دسته‌جمعی با diff سه‌حالته.
- **موتور O(L) با سقف 2048 قانون و `WireRule` سبک (`policy.go`، `ipc/`، `DaemonClient.swift`):** افزایش سقف از `512` به `2048`، جایگزینی اسکن خطی با نقشه‌های پسوندی معکوس و CIDR (`456.7 ns/op` و `0 allocs/op` روی `N=2048`)، ارسال `WireRule` سبک (بدترین حالت `626.1 KiB` زیر سقف `1 MiB`)، محدودسازی قطعی `PopulateResetTargets` به `64` دامنه و صف کنترلی `.userInteractive` (`controlQueue`) برای `disable`/`disarmForQuit`/`pauseKillSwitch` و خاموش‌کردن فوری `strictUnlisted`.
- **رفع قطعی `strictUnlisted` و سخت‌سازی مسیر داده (`MainWindowView.swift`، `PopoverView.swift`، `Store.swift`، `stack.go`، `dns.go`):**
  - اصلاح برچسب گمراه‌کننده `strictUnlisted` به «حالت فقط-لیست‌سفید» (مسدودسازی همه ترافیک خارج از لیست حتی وقتی VPN متصل است)، افزودن دیالوگ تأیید هنگام نبود قانون Force VPN، بنر هشدار قرمز با دکمه یک‌کلیکی خاموش‌کردن در `Overview`/`Destinations`/`Popover` (از روی `controlQueue` بدون توقف پشت `busy` و با تطبیق پاسخ دیمن) و لاگ `[WARN]` محدودشده روی `ActionBlock`.
  - رفع باگ `defer releaseFake()`، خروج dialهای deferred TCP و `QUICAcc` از `utunReadLoop`، جداسازی context در singleflight DNS، سقف `2048` برای `aCache`، پاک‌سازی `TypeSVCB` (64)، بررسی TXID در پاسخ UDP DNS، تکه‌تکه‌کردن `pumpSOCKS5UDPReplies`، سقوط به `ErrUseFakeIPFallback` روی برخورد CIDR مستقیم و خروج `pfctl` از زیر `DaemonApp.mu`.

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

مجوز مدیر فقط **یک‌بار هنگام نصب** از طریق بسته `DirectRoute-1.5.2.pkg` دریافت می‌شود. در ارتقا از `v1.0.x`/`v1.1.0`/`v1.2.x`/`v1.3.x`/`v1.4.x`/`v1.5.x` اسکریپت `preinstall` ابتدا دیمن فعال را به‌صورت ایمن unload می‌کند تا هیچ مسیر یا پردازش یتیمی باقی نماند.

1. مقدار `SHA-256` بسته `DirectRoute-1.5.2.pkg` را بررسی کنید:

   ```text
   2926d85cfdf33b43c49bc6b5f0fa4edaa99294fc1eb4a9cb7c37f7c388943aa7
   ```

2. به دلیل امضای محلی (`codesign --sign - --options runtime`)، برای نصب بدون خطای Gatekeeper در **macOS 15 تا 26**:

   ```sh
   xattr -d com.apple.quarantine DirectRoute-1.5.2.pkg
   sudo installer -pkg DirectRoute-1.5.2.pkg -target /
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
> **مرز دقیق راستی‌آزمایی:** تمام آزمون‌های خودکار (shell lint `6/6`، `agy_inspector.py --fast` در `155.5ms`، `jscpd` با `3.62%` روی `dns.go`/`stack.go`، `rumdl`، `agy-pub-audit --mode=release` با `0` خطا، `go test -p 2 -parallel 2 -race -count=1` روی هر 10 پکیج Go شامل آزمون‌های `v1.5.2`، هر 3 مجموعه آزمون Swift با `-O -warnings-as-errors` و تأیید `CDHash` بسته `DirectRoute-1.5.2.pkg` با مقدار `d575d36e8775e4f96c2f9b5856ce3db8bff8d1a3`، امضا، `otool -L`، `plutil` و `newsyslog.d`) در `tests/test_pkg_verify.py` موفق بوده‌اند. نصب ارتقایی زنده (`sudo installer`)، هم‌زیستی با Happ (`149.102.229.178`)، ماتریس زنده 17/18 سایت (اجرای `v1.5.1` پیشین) و بهداشت PF روی ماشین هدف تأیید شدند؛ آزمون کامل `tcpdump` چند-VPN در `tests/verify_live_leaks.sh` نیازمند اجرای تعاملی با `sudo` کنار هر VPN فعال است.

## مجوز (License)

Copyright 2026 arsam (`ar-sam`).

DirectRoute تحت مجوز [Apache License, Version 2.0](LICENSE) منتشر شده است. فهرست کتابخانه‌ها و اجزای متن‌باز شخص ثالث در فایل [NOTICE](NOTICE) درج شده است.
