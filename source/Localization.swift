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
}
