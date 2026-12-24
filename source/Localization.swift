import Foundation

enum L10n {
  static func t(_ fa: Bool, _ persian: String, _ english: String) -> String {
    fa ? persian : english
  }

  static func actionLabel(_ action: RuleAction, fa: Bool) -> String {
    switch action {
    case .direct:
      return t(fa, "مستقیم", "Direct")
    case .vpn:
      return t(fa, "فقط از VPN", "Force VPN")
    case .block:
      return t(fa, "مسدود", "Block")
    }
  }

  static func kindLabel(_ kind: RuleKind, fa: Bool) -> String {
    switch kind {
    case .domain:
      return t(fa, "دامنه و زیردامنه‌ها", "Domain + Subdomains")
    case .exact:
      return t(fa, "فقط دقیق", "Exact Only")
    case .wildcard:
      return t(fa, "*.زیردامنه", "*.Subdomain")
    case .cidr:
      return t(fa, "بازه IP", "CIDR")
    case .ip:
      return t(fa, "آدرس IP", "IP")
    }
  }

  static func dnsModeLabel(_ mode: DNSMode, fa: Bool) -> String {
    switch mode {
    case .auto:
      return t(fa, "خودکار", "Auto")
    case .localDHCP:
      return t(fa, "DNS محلی", "Local DHCP")
    case .encrypted:
      return t(fa, "رمزنگاری‌شده", "Encrypted")
    }
  }

  static func vpnKindLabel(_ kind: ActiveVPNKind, fa: Bool) -> String {
    switch kind {
    case .happTun:
      return t(fa, "Happ TUN", "Happ TUN")
    case .happProxy:
      return t(fa, "Happ Proxy", "Happ Proxy")
    case .openvpn:
      return t(fa, "OpenVPN", "OpenVPN")
    case .amnezia:
      return t(fa, "AmneziaVPN", "AmneziaVPN")
    case .wireguard:
      return t(fa, "WireGuard", "WireGuard")
    case .ikev2:
      return t(fa, "IKEv2", "IKEv2")
    case .other:
      return t(fa, "VPN دیگر", "Other VPN")
    case .none:
      return t(fa, "بدون VPN", "None")
    }
  }

  static func groupLabel(_ group: String, fa: Bool) -> String {
    guard fa else { return group }
    switch group {
    case "General": return "عمومی"
    case "Banking": return "بانک و پرداخت"
    case "Government": return "خدمات دولتی"
    case "Local Services": return "سرویس‌های روزمره"
    case "Media": return "رسانه"
    case "Local Network": return "شبکه داخلی"
    case "Verification": return "آزمایش مسیر"
    default: return group
    }
  }

  static func excludedAppStateLabel(_ state: ExcludedAppState, pidCount: Int, fa: Bool) -> String {
    switch state {
    case .running:
      return t(fa, "در حال اجرا (\(pidCount) پردازش)", "Running (\(pidCount) proc)")
    case .stopped:
      return t(fa, "متوقف", "Stopped")
    case .missing:
      return t(fa, "مسیر گمشده", "Missing")
    case .rejected:
      return t(fa, "رد شده", "Rejected")
    }
  }

  static func safariBlockedReason(fa: Bool) -> String {
    t(
      fa,
      "Safari به‌دلیل استفاده از سرویس اشتراکی سیستم (com.apple.WebKit.Networking) قابل تفکیک مستقل نیست؛ به‌جای آن از Chrome، Firefox، Brave یا Edge استفاده کنید یا دامنه‌ها را مستقیماً اضافه کنید.",
      "Safari cannot be excluded per-app because its traffic runs inside the shared system daemon com.apple.WebKit.Networking. Use Chrome, Firefox, Brave, or Edge, or add domains directly."
    )
  }

  static func sharedSystemDaemonWarning(fa: Bool) -> String {
    t(
      fa,
      "بخشی از دانلودها و درخواست‌های این اپلیکیشن ممکن است از پردازش‌های اشتراکی سیستم (nsurlsessiond / cloudd) عبور کند.",
      "Some downloads and sync requests from this app may pass through shared system daemons (nsurlsessiond / cloudd)."
    )
  }

  static func heavyBrowserMTUHint(fa: Bool) -> String {
    t(
      fa,
      "نکته: برای پایداری صفحات سنگین، MTU تونل روی ۱۲۸۰ تنظیم شده است.",
      "Note: Tunnel MTU is tuned to 1280 for smooth browser compatibility."
    )
  }

  static func strictKillSwitchDescription(fa: Bool) -> String {
    t(
      fa,
      "پس از قطع شدن VPN، تمام ترافیک متعلق به VPN و نامشخص مسدود می‌ماند؛ اپلیکیشن‌های استثناشده و قوانین مستقیم صریح روی اینترنت اصلی آنلاین باقی می‌مانند.",
      "Blocks VPN-bound traffic when VPN drops; excluded apps stay online on your direct connection."
    )
  }

  static func appPathError(_ err: AppPathValidationError, fa: Bool) -> String {
    switch err {
    case .relativePath:
      return t(fa, "مسیر اپلیکیشن باید مطلق باشد.", "App path must be absolute.")
    case .tempDirectory:
      return t(
        fa,
        "افزودن اپلیکیشن از مسیرهای موقت (/tmp یا /var/tmp) مجاز نیست.",
        "Apps inside temporary directories (/tmp or /var/tmp) are not allowed."
      )
    case .worldWritable:
      return t(
        fa,
        "این مسیر یا پوشهٔ والد آن دسترسی نوشتن عمومی (world-writable) دارد و مجاز نیست.",
        "This path or its parent directory is world-writable and rejected for security."
      )
    case .missing:
      return t(fa, "فایل اپلیکیشن در این مسیر یافت نشد.", "App bundle not found at this path.")
    case .notAnAppBundle:
      return t(fa, "فقط بسته‌های اپلیکیشن (.app) پشتیبانی می‌شوند.", "Only .app bundles are supported.")
    case .safariBlocked:
      return safariBlockedReason(fa: fa)
    case .protectedSystem:
      return t(
        fa,
        "DirectRoute و اپلیکیشن‌های VPN قابل استثنا شدن نیستند.",
        "DirectRoute and VPN apps cannot be excluded."
      )
    }
  }
}
