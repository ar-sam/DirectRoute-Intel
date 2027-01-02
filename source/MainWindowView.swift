import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct MainWindowView: View {
  @ObservedObject var store: Store

  var body: some View {
    HStack(spacing: 0) {
      SidebarView(store: store)
        .frame(width: 226)
        .background(Color(NSColor.controlBackgroundColor).opacity(0.65))

      Divider()

      Group {
        switch store.selectedSection {
        case .overview:
          OverviewSectionView(store: store)
        case .destinations:
          DestinationsSectionView(store: store)
        case .compatibility:
          CompatibilitySectionView(store: store)
        case .diagnostics:
          DiagnosticsSectionView(store: store)
        }
      }
      .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
    .frame(minWidth: 840, minHeight: 580)
    .environment(\.layoutDirection, store.fa ? .rightToLeft : .leftToRight)
  }
}

// MARK: - Sidebar

private struct SidebarView: View {
  @ObservedObject var store: Store

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      // Brand Header
      HStack(spacing: 10) {
        ZStack {
          RoundedRectangle(cornerRadius: 10)
            .fill(Color.teal.opacity(0.16))
            .frame(width: 36, height: 36)
          Image(systemName: "arrow.triangle.branch")
            .font(.system(size: 18, weight: .semibold))
            .foregroundColor(.teal)
        }
        VStack(alignment: .leading, spacing: 2) {
          Text("DirectRoute")
            .font(.system(size: 16, weight: .semibold))
          Text("v1.5.2")
            .font(.system(size: 11))
            .foregroundColor(.secondary)
        }
      }
      .padding(.horizontal, 14)
      .padding(.top, 16)

      // Navigation Items
      VStack(spacing: 4) {
        sidebarButton(.overview, icon: "shield.lefthalf.filled",
                      title: store.t("نمای کلی و آزمایش", "Overview & Verifier"))
        sidebarButton(.destinations, icon: "globe",
                      title: store.t("مقصدها و بسته‌ها", "Destinations & Presets"),
                      badge: "\(store.enabledRuleCount)")
        sidebarButton(.compatibility, icon: "slider.horizontal.3",
                      title: store.t("تنظیمات و سازگاری", "Settings & Compatibility"))
        sidebarButton(.diagnostics, icon: "doc.text",
                      title: store.t("گزارش و حذف نصب", "Diagnostics & Uninstall"))
      }
      .padding(.horizontal, 10)

      Spacer()

      Divider()
        .padding(.horizontal, 12)

      // Footer Toggles
      VStack(alignment: .leading, spacing: 10) {
        HStack {
          Text(store.t("زبان برنامه", "Language"))
            .font(.system(size: 12))
            .foregroundColor(.secondary)
          Spacer()
          Button {
            store.setLanguage(persian: !store.fa)
          } label: {
            Text(store.fa ? "فارسی 🇮🇷" : "English")
              .font(.system(size: 11, weight: .medium))
              .padding(.horizontal, 8)
              .padding(.vertical, 3)
              .background(Color.secondary.opacity(0.14))
              .cornerRadius(6)
          }
          .buttonStyle(.plain)
        }

        Toggle(
          store.t("مخفی کردن آیکون Dock", "Hide Dock Icon"),
          isOn: Binding(
            get: { store.hiddenDock },
            set: { store.setHideDock($0) }
          )
        )
        .font(.system(size: 12))
        .toggleStyle(.checkbox)

        HStack(spacing: 6) {
          Circle()
            .fill(store.daemonReachable ? (store.isArmed ? Color.teal : Color.green) : Color.orange)
            .frame(width: 7, height: 7)
          Text(
            store.daemonReachable
              ? store.t("سرویس پس‌زمینه متصل", "Service Connected")
              : store.t("حالت آفلاین (بدون سرویس)", "Service Offline")
          )
          .font(.system(size: 11))
          .foregroundColor(.secondary)
        }
      }
      .padding(.horizontal, 14)
      .padding(.bottom, 14)
    }
  }

  private func sidebarButton(
    _ section: MainSection,
    icon: String,
    title: String,
    badge: String? = nil
  ) -> some View {
    let selected = store.selectedSection == section
    return Button {
      store.selectedSection = section
    } label: {
      HStack(spacing: 9) {
        Image(systemName: icon)
          .font(.system(size: 13, weight: .medium))
          .frame(width: 18)
          .foregroundColor(selected ? .white : .teal)
        Text(title)
          .font(.system(size: 13, weight: selected ? .semibold : .regular))
          .foregroundColor(selected ? .white : .primary)
        Spacer()
        if let badge {
          Text(badge)
            .font(.system(size: 11, weight: .medium))
            .padding(.horizontal, 6)
            .padding(.vertical, 1)
            .background(selected ? Color.white.opacity(0.22) : Color.secondary.opacity(0.14))
            .foregroundColor(selected ? .white : .secondary)
            .cornerRadius(8)
        }
      }
      .padding(.horizontal, 10)
      .padding(.vertical, 8)
      .background(selected ? Color.teal : Color.clear)
      .cornerRadius(8)
      .contentShape(Rectangle())
    }
    .buttonStyle(.plain)
  }
}

// MARK: - Section 1: Overview & Real Egress/Leak Verifier

private struct OverviewSectionView: View {
  @ObservedObject var store: Store
  @ObservedObject var verifier: EgressVerifier

  init(store: Store) {
    self.store = store
    self.verifier = store.verifier
  }

  var body: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 18) {
        // Section Header
        HStack {
          VStack(alignment: .leading, spacing: 3) {
            Text(store.t("نمای کلی و آزمایش مسیر واقعی", "Overview & Real Route Verifier"))
              .font(.system(size: 22, weight: .bold))
            Text(
              store.t(
                "وب‌سایت‌های انتخابی با IP ایران باز می‌شوند و بقیه اینترنت درون VPN می‌ماند.",
                "Selected websites use your local internet while everything else stays protected in your VPN."
              )
            )
            .font(.system(size: 13))
            .foregroundColor(.secondary)
          }
          Spacer()
          Button {
            Task { await store.refreshStatus() }
          } label: {
            Image(systemName: "arrow.clockwise")
          }
          .buttonStyle(.bordered)
          .help(store.t("بازخوانی وضعیت", "Refresh status"))
        }

        // Migration notice if applicable
        if let notice = store.migrationNotice {
          InfoBanner(color: .teal, icon: "checkmark.circle.fill", text: notice) {
            store.migrationNotice = nil
          }
        }

        // Offline / Daemon Not Installed Banner
        if !store.daemonReachable {
          InfoBanner(
            color: .orange,
            icon: "info.circle.fill",
            text: store.t(
              "سرویس پس‌زمینه DirectRoute هنوز در سیستم فعال نیست. قوانین شما به‌صورت امن ذخیره می‌شوند و برای فعال‌سازی تفکیک سراسری، فایل نصبی (.pkg) را اجرا کنید.",
              "The DirectRoute background service is not active yet. Your rules are saved safely; install the DirectRoute package (.pkg) to enable system-wide splitting."
            )
          )
        } else if let err = store.displayedErrorBanner {
          InfoBanner(color: .red, icon: "exclamationmark.triangle.fill", text: err) {
            store.statusBannerMessage = nil
          }
        }

        AdvisoryBannersView(store: store)

        // Master Status Hero Card
        HStack(spacing: 16) {
          VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
              StatusPill(
                label: masterStatusTitle,
                color: !store.daemonReachable
                  ? .orange
                  : (store.isTransitioningOrRetrying
                    ? .orange
                    : (store.daemonStatus.state == .error
                      ? .red
                      : (store.isArmed ? .teal : .secondary)))
              )
              if store.isArmed && store.effectiveVPN.kind != .none {
                StatusPill(
                  label: store.t("تفکیک فعال", "Splitting Active"),
                  color: .green
                )
              }
              if store.daemonReachable && store.daemonStatus.vpnStalled {
                StatusPill(
                  label: L10n.vpnStalledBadgeLabel(fa: store.fa),
                  color: .orange
                )
              }
              if store.daemonReachable && store.daemonStatus.reconnectPauseActive {
                StatusPill(
                  label: L10n.reconnectPauseBadgeLabel(
                    remainingSec: store.daemonStatus.reconnectPauseRemainingSec,
                    fa: store.fa
                  ),
                  color: .orange
                )
              }
            }
            Text(masterStatusDescription)
              .font(.system(size: 13))
              .foregroundColor(.secondary)
              .fixedSize(horizontal: false, vertical: true)
          }
          Spacer()
          HStack(spacing: 8) {
            if store.isStrictKillSwitchActive {
              Button {
                Task { await store.emergencyDisarm() }
              } label: {
                HStack(spacing: 5) {
                  Image(systemName: "shield.slash.fill")
                  Text(store.t("Disarm اضطراری", "Emergency Disarm"))
                }
                .font(.system(size: 12, weight: .semibold))
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
              }
              .buttonStyle(.borderedProminent)
              .tint(.red)
            }
            Button {
              store.toggleMaster()
            } label: {
              HStack(spacing: 6) {
                Image(systemName: "power")
                Text(
                  store.isArmed
                    ? store.t("خاموش کردن", "Turn Off")
                    : store.t("روشن کردن", "Turn On")
                )
              }
              .font(.system(size: 13, weight: .semibold))
              .padding(.horizontal, 14)
              .padding(.vertical, 8)
            }
            .buttonStyle(.borderedProminent)
            .tint(store.isArmed ? .gray : .teal)
            .disabled(store.busy || !store.daemonReachable)
          }
        }
        .padding(16)
        .background(Color.secondary.opacity(0.08))
        .cornerRadius(12)

        // Active VPN & Local Network Cards
        HStack(spacing: 12) {
          DetailMetricCard(
            title: store.t("وضعیت VPN فعلی", "Active VPN"),
            value: L10n.vpnKindLabel(store.effectiveVPN.kind, fa: store.fa),
            subtitle: vpnDetailSubtitle,
            icon: store.effectiveVPN.kind == .none ? "wifi.slash" : "lock.shield",
            accent: store.effectiveVPN.kind == .none ? .secondary : .teal
          )
          DetailMetricCard(
            title: store.t("اینترنت اصلی (مسیر مستقیم)", "Local Internet (Direct Path)"),
            value: store.effectivePhysicalInterface ?? store.t("یافت نشد", "Unavailable"),
            subtitle: store.effectivePhysicalGateway.map {
              store.t("دروازه شبکه: \($0)", "Gateway: \($0)")
            } ?? store.t("اتصال Wi-Fi یا کابل متصل نیست", "No active Wi-Fi or Ethernet gateway"),
            icon: "network",
            accent: store.effectivePhysicalInterface != nil ? .blue : .secondary
          )
        }

        // Visual Split Flow Summary
        VStack(alignment: .leading, spacing: 10) {
          Text(store.t("مسیر ترافیک برنامه‌ها", "How Your Traffic Flows"))
            .font(.system(size: 14, weight: .semibold))

          HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
              Label(
                store.t("فهرست مستقیم (\(store.enabledRuleCount) مورد)",
                        "Direct List (\(store.enabledRuleCount) rules)"),
                systemImage: "arrow.up.right.circle.fill"
              )
              .font(.system(size: 13, weight: .semibold))
              .foregroundColor(.teal)
              Text(
                store.t(
                  "سایت‌های بانکی، دولتی و دامنه‌های انتخابی شما مستقیماً از اینترنت اصلی باز می‌شوند.",
                  "Your chosen websites open directly over your local ISP without dropping your VPN."
                )
              )
              .font(.system(size: 12))
              .foregroundColor(.secondary)
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.teal.opacity(0.08))
            .cornerRadius(10)

            VStack(alignment: .leading, spacing: 4) {
              Label(
                store.t("سایر وب‌سایت‌ها و برنامه‌ها", "All Other Websites & Apps"),
                systemImage: "shield.fill"
              )
              .font(.system(size: 13, weight: .semibold))
              .foregroundColor(.blue)
              Text(
                store.t(
                  "سایر سایت‌ها (حتی سایت‌هایی که روی CDN مشترک هستند) با امنیت کامل از VPN عبور می‌کنند.",
                  "Everything else (even sites sharing the same CDN IP) stays safely inside your VPN."
                )
              )
              .font(.system(size: 12))
              .foregroundColor(.secondary)
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.blue.opacity(0.08))
            .cornerRadius(10)
          }
        }
        .padding(14)
        .background(Color.secondary.opacity(0.06))
        .cornerRadius(12)

        // Real Egress & Leak Verifier Card
        EgressVerifierCard(store: store, verifier: verifier)
      }
      .padding(22)
    }
  }

  private var masterStatusTitle: String {
    if !store.daemonReachable {
      return store.t("سرویس پس‌زمینه نصب نیست", "Service Not Running")
    }
    if store.daemonStatus.transitionGraceActive {
      return store.t("در حال انتقال VPN (Fail-Closed)", "Transitioning VPN (Fail-Closed)")
    }
    if store.daemonStatus.state == .retrying {
      return store.t("در حال تلاش مجدد…", "Retrying…")
    }
    if store.daemonStatus.state == .error {
      return store.t("نیازمند بررسی", "Attention Needed")
    }
    if store.daemonStatus.enabled && store.daemonStatus.state == .standby {
      return store.t("در انتظار اتصال VPN (آماده خودکار)", "Waiting for VPN (Auto-armed)")
    }
    if store.isArmed {
      return store.t("DirectRoute روشن است", "DirectRoute is On")
    }
    return store.t("DirectRoute خاموش است", "DirectRoute is Off")
  }

  private var masterStatusDescription: String {
    if !store.daemonReachable {
      return store.t(
        "هنوز اتصالی به سرویس سیستم برقرار نشده است. می‌توانید فهرست مقصدها را از همین الان آماده کنید.",
        "Not connected to the system service yet. You can still organize your destination lists now.")
    }
    if store.daemonStatus.enabled && store.daemonStatus.state == .standby {
      return store.t(
        "DirectRoute روشن و در حالت آماده است؛ اینترنت عادی شما بدون تغییر کار می‌کند و به‌محض اتصال VPN تفکیک خودکار شروع می‌شود.",
        "DirectRoute is armed in standby: normal traffic is untouched and splitting starts automatically the instant your VPN connects.")
    }
    if store.isArmed {
      return store.t(
        "همه مرورگرها و برنامه‌های مک به‌صورت خودکار و بدون نیاز به تنظیم دستی از این قوانین پیروی می‌کنند.",
        "All browsers and apps on your Mac automatically follow these rules with zero manual proxy setup.")
    }
    return store.t(
      "برای شروع تفکیک مستقیم مقصدها بدون قطع VPN، کلید روشن را بزنید.",
      "Turn on to route selected destinations directly while keeping your VPN connected.")
  }

  private var vpnDetailSubtitle: String {
    var parts: [String] = []
    if let iface = store.effectiveVPN.interfaceName { parts.append(iface) }
    if let port = store.effectiveVPN.proxyPort { parts.append("127.0.0.1:\(port)") }
    if store.effectiveVPN.killSwitchActive {
      parts.append(store.t("Kill-Switch فعال", "Kill-Switch Active"))
    }
    if parts.isEmpty {
      return store.effectiveVPN.kind == .none
        ? store.t("هیچ VPN فعالی شناسایی نشد", "No active VPN detected")
        : store.t("متصل", "Connected")
    }
    return parts.joined(separator: " · ")
  }
}

private struct EgressVerifierCard: View {
  @ObservedObject var store: Store
  @ObservedObject var verifier: EgressVerifier

  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack {
        VStack(alignment: .leading, spacing: 3) {
          Text(store.t("آزمایش واقعی IP و نشت اطلاعات", "Real Egress & Leak Verifier"))
            .font(.system(size: 15, weight: .semibold))
          Text(
            store.t(
              "این آزمایش مستقیماً از داخل DirectRoute اجرا می‌شود تا مسیر واقعی اینترنت و VPN مقایسه شود.",
              "Runs live probes directly from DirectRoute to verify your real Direct IP vs VPN IP, IPv6, and DNS."
            )
          )
          .font(.system(size: 12))
          .foregroundColor(.secondary)
        }
        Spacer()
        Button {
          store.runLeakVerification(autoAddCanary: false)
        } label: {
          HStack(spacing: 6) {
            if verifier.report.running {
              ProgressView()
                .scaleEffect(0.65)
                .frame(width: 14, height: 14)
            } else {
              Image(systemName: "antenna.radiowaves.left.and.right")
            }
            Text(
              verifier.report.running
                ? store.t("در حال آزمایش…", "Testing…")
                : store.t("اجرای آزمایش مسیر", "Run Route & Leak Check")
            )
          }
          .font(.system(size: 12, weight: .semibold))
        }
        .buttonStyle(.borderedProminent)
        .tint(.teal)
        .disabled(verifier.report.running)
      }

      if verifier.report.completedAt == nil && !verifier.report.running {
        Text(
          store.t(
            "برای اطمینان از اینکه سایت‌های مستقیم با IP واقعی شما و بقیه با IP سرور VPN باز می‌شوند، آزمایش را اجرا کنید.",
            "Run a check to confirm direct destinations see your ISP IP while normal traffic shows your VPN IP."
          )
        )
        .font(.system(size: 12))
        .foregroundColor(.secondary)
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.secondary.opacity(0.06))
        .cornerRadius(8)
      }

      if verifier.report.completedAt != nil {
        let rep = verifier.report

        if !rep.directCanaryInRules {
          HStack {
            Image(systemName: "info.circle.fill")
              .foregroundColor(.orange)
            Text(
              store.t(
                "نشانی آزمایشی «\(rep.directCanaryHost)» در فهرست مستقیم نیست؛ بنابراین هر دو IP از مسیر فعلی گرفته شدند.",
                "Test host \"\(rep.directCanaryHost)\" is not in your Direct list yet, so both IP probes took the default path."
              )
            )
            .font(.system(size: 12))
            Spacer()
            Button(store.t("افزودن و آزمایش مجدد", "Add Test Host & Verify")) {
              store.runLeakVerification(autoAddCanary: true)
            }
            .buttonStyle(.bordered)
            .font(.system(size: 11, weight: .medium))
          }
          .padding(10)
          .background(Color.orange.opacity(0.1))
          .cornerRadius(8)
        }

        // IP Comparison Row
        HStack(spacing: 12) {
          ProbeBox(
            title: store.t("IP مسیر مستقیم", "Direct Egress IP"),
            host: rep.directCanaryHost,
            ip: rep.directIP,
            error: rep.directError,
            fa: store.fa
          )
          ProbeBox(
            title: store.t("IP مسیر VPN", "VPN Egress IP"),
            host: rep.vpnCanaryHost,
            ip: rep.vpnIP,
            error: rep.vpnError,
            fa: store.fa
          )
        }

        // Verdicts
        VStack(spacing: 8) {
          VerdictRow(
            verdict: rep.splitVerdict,
            title: store.t("تفکیک IP مستقیم و VPN", "Direct vs VPN Split"),
            detail: splitVerdictMessage(rep)
          )
          VerdictRow(
            verdict: rep.ipv6Verdict,
            title: store.t("بررسی نشت IPv6", "IPv6 Leak Check"),
            detail: store.fa ? rep.ipv6DetailFa : rep.ipv6DetailEn
          )
          VerdictRow(
            verdict: rep.dnsVerdict,
            title: store.t("بررسی پاسخگویی DNS", "DNS Resolution Check"),
            detail: store.fa ? rep.dnsDetailFa : rep.dnsDetailEn
          )
          if let sample = rep.sampleDomainHost {
            let ok = rep.sampleDomainStatus != nil
            VerdictRow(
              verdict: ok ? .pass : .warning,
              title: store.t("تست اتصال به \(sample)", "Reachability: \(sample)"),
              detail: ok
                ? store.t(
                  "پاسخ HTTPS دریافت شد (کد \(rep.sampleDomainStatus ?? 200) · \(rep.sampleDomainLatencyMs ?? 0) میلی‌ثانیه)",
                  "HTTPS reachable (HTTP \(rep.sampleDomainStatus ?? 200) · \(rep.sampleDomainLatencyMs ?? 0) ms)"
                )
                : (rep.sampleDomainError ?? store.t("پاسخ دریافت نشد", "Unreachable"))
            )
          }
        }
      }
    }
    .padding(16)
    .background(Color.secondary.opacity(0.08))
    .cornerRadius(12)
  }

  private func splitVerdictMessage(_ rep: VerificationReport) -> String {
    if !rep.directCanaryInRules {
      return store.t(
        "برای مقایسه واقعی دو IP، دکمه «افزودن و آزمایش مجدد» را بزنید.",
        "Click \"Add Test Host & Verify\" to compare a Direct IP against your VPN IP.")
    }
    if let d = rep.directIP, let v = rep.vpnIP {
      if d != v {
        return store.t(
          "عالی! IP مستقیم (\(d)) با IP سرور VPN (\(v)) متفاوت است.",
          "Verified! Direct IP (\(d)) differs from VPN IP (\(v)).")
      } else {
        return store.t(
          "هر دو مسیر یک IP (\(d)) را برگرداندند. اگر VPN روشن است، مطمئن شوید DirectRoute فعال باشد.",
          "Both probes returned \(d). Ensure DirectRoute and your VPN are both active.")
      }
    }
    return store.t(
      "یکی از دو آزمایش IP به پاسخ نرسید. اتصال اینترنت و VPN را بررسی کنید.",
      "One of the IP probes failed to respond. Check your internet and VPN connection.")
  }
}

private struct ProbeBox: View {
  let title: String
  let host: String
  let ip: String?
  let error: String?
  let fa: Bool

  var body: some View {
    VStack(alignment: .leading, spacing: 4) {
      Text(title)
        .font(.system(size: 11, weight: .medium))
        .foregroundColor(.secondary)
      if let ip {
        Text(ip)
          .font(.system(size: 16, weight: .bold, design: .monospaced))
          .textSelection(.enabled)
      } else {
        Text(error ?? L10n.t(fa, "خطا در دریافت", "Failed"))
          .font(.system(size: 12))
          .foregroundColor(.orange)
      }
      Text(host)
        .font(.system(size: 10, design: .monospaced))
        .foregroundColor(.secondary)
    }
    .padding(10)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(Color(NSColor.controlBackgroundColor))
    .cornerRadius(8)
  }
}

private struct VerdictRow: View {
  let verdict: CheckVerdict
  let title: String
  let detail: String

  var body: some View {
    HStack(spacing: 10) {
      Image(systemName: iconName)
        .foregroundColor(iconColor)
        .font(.system(size: 14))
      VStack(alignment: .leading, spacing: 1) {
        Text(title)
          .font(.system(size: 12, weight: .semibold))
        Text(detail)
          .font(.system(size: 11))
          .foregroundColor(.secondary)
      }
      Spacer()
    }
    .padding(.horizontal, 10)
    .padding(.vertical, 7)
    .background(Color(NSColor.controlBackgroundColor).opacity(0.75))
    .cornerRadius(8)
  }

  private var iconName: String {
    switch verdict {
    case .pass: return "checkmark.circle.fill"
    case .warning: return "exclamationmark.triangle.fill"
    case .fail: return "xmark.circle.fill"
    default: return "circle"
    }
  }

  private var iconColor: Color {
    switch verdict {
    case .pass: return .green
    case .warning: return .orange
    case .fail: return .red
    default: return .secondary
    }
  }
}

// MARK: - Section 2: Destinations & Presets

private struct DestinationsSectionView: View {
  @ObservedObject var store: Store

  @State private var newRuleTarget = ""
  @State private var newRuleAction: RuleAction = .direct
  @State private var newRuleGroup = "General"
  @State private var newRuleExactOnly = false
  @State private var newRuleDNSMode: DNSMode = .auto
  @State private var showImportExport = false
  @State private var showNewProfileAlert = false
  @State private var newProfileName = ""
  @State private var showDiscoverySheet = false
  @State private var discoveryInitialURL: String? = nil
  @State private var discoveryParentRule: RuleDTO? = nil
  @State private var showAuditSheet = false
  @State private var expandedParentIDs: Set<String> = []
  @State private var tempApexActive = false
  @State private var tempApexDomain: String? = nil
  @State private var pendingDeleteRule: RuleDTO? = nil
  @State private var pendingDeleteOrphans: [RuleDTO] = []
  @State private var showStrictUnlistedAlert = false

  private var availableGroups: [String] {
    let groups = Set(store.activeProfile.rules.map(\.group))
    return ["ALL"] + groups.sorted()
  }

  private var filteredRules: [RuleDTO] {
    store.activeProfile.rules.filter { rule in
      let matchesGroup = store.selectedRuleGroup == "ALL" || rule.group == store.selectedRuleGroup
      let q = store.ruleSearchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
      let matchesQuery = q.isEmpty || rule.target.lowercased().contains(q)
        || rule.group.lowercased().contains(q)
      return matchesGroup && matchesQuery
    }
  }

  private var effectivelyEnabledIDs: Set<String> {
    RuleCompiler.effectivelyEnabledRuleIDs(for: store.activeProfile.rules)
  }

  /// Rules shown at top level: hides non-independent children whose parent is also visible
  /// so they appear strictly 1 level under their parent when expanded.
  private var topLevelRules: [RuleDTO] {
    let visibleUUIDs = Set(filteredRules.compactMap { UUID(uuidString: $0.id) })
    return filteredRules.filter { rule in
      guard !rule.independentlyPinned, !rule.parentRuleIDs.isEmpty else { return true }
      return !rule.parentRuleIDs.contains(where: { visibleUUIDs.contains($0) })
    }
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      // Header + Profile Controls
      HStack(spacing: 10) {
        VStack(alignment: .leading, spacing: 2) {
          Text(store.t("مقصدها و اپلیکیشن‌ها", "Destinations & Apps"))
            .font(.system(size: 22, weight: .bold))
          Text(
            store.destinationsTab == .domains
              ? store.t(
                "تعیین کنید کدام سایت‌ها یا بازه‌های IP مستقیم، فقط از VPN یا مسدود باشند.",
                "Choose which domains, subdomains, or IP ranges go Direct, stay in VPN, or are Blocked."
              )
              : store.t(
                "اپلیکیشن‌هایی را انتخاب کنید که تمام ترافیکشان (بدون نیاز به لیست دامنه) مستقیم روی اینترنت اصلی برود.",
                "Choose apps whose traffic bypasses VPN directly over your local internet connection."
              )
          )
          .font(.system(size: 12))
          .foregroundColor(.secondary)
        }
        Spacer()

        Picker(
          "",
          selection: Binding(
            get: { store.settings.selected },
            set: { store.selectProfile(index: $0) }
          )
        ) {
          ForEach(Array(store.settings.profiles.enumerated()), id: \.offset) { idx, prof in
            Text(prof.name).tag(idx)
          }
        }
        .labelsHidden()
        .frame(width: 130)

        Button {
          newProfileName = ""
          showNewProfileAlert = true
        } label: {
          Image(systemName: "plus")
        }
        .buttonStyle(.bordered)
        .help(store.t("ساخت پروفایل جدید", "New profile"))

        if store.destinationsTab == .domains {
          Text("\(store.totalRuleCount) / \(AppConstants.maxRules)")
            .font(.system(size: 11, weight: .semibold, design: .monospaced))
            .foregroundColor(
              store.totalRuleCount >= Int(Double(AppConstants.maxRules) * 0.9) ? .orange : .secondary
            )
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(Color.secondary.opacity(0.09))
            .cornerRadius(6)
            .environment(\.layoutDirection, .leftToRight)

          Button {
            showAuditSheet = true
          } label: {
            HStack(spacing: 4) {
              Image(systemName: "checklist")
              Text(store.t("ممیزی و به‌روزرسانی قوانین موجود", "Audit & Upgrade"))
            }
            .font(.system(size: 12))
          }
          .buttonStyle(.bordered)

          Button {
            showImportExport = true
          } label: {
            HStack(spacing: 4) {
              Image(systemName: "square.and.arrow.down")
              Text(store.t("ورود / خروجی", "Import / Export"))
            }
            .font(.system(size: 12))
          }
          .buttonStyle(.bordered)
        }
      }

      // Segmented Switcher: Domains & IPs | Applications
      Picker("", selection: $store.destinationsTab) {
        Text(store.t("دامنه‌ها و IPها", "Domains & IPs")).tag(DestinationsTab.domains)
        Text(store.t("اپلیکیشن‌ها", "Applications")).tag(DestinationsTab.applications)
      }
      .pickerStyle(.segmented)
      .frame(width: 280)

      if store.destinationsTab == .applications {
        ExcludedAppsView(store: store)
      } else {
      // Add Rule Bar
      VStack(alignment: .leading, spacing: 6) {
        HStack(spacing: 8) {
          TextField(
            store.t("example.com  یا  https://...  یا  192.168.1.0/24",
                    "example.com  or  https://...  or  192.168.1.0/24"),
            text: $newRuleTarget
          )
          .textFieldStyle(.roundedBorder)
          .onSubmit { submitNewRule() }

          Picker("", selection: $newRuleAction) {
            ForEach(RuleAction.allCases, id: \.self) { action in
              Text(L10n.actionLabel(action, fa: store.fa)).tag(action)
            }
          }
          .labelsHidden()
          .frame(width: 115)

          Picker("", selection: $newRuleGroup) {
            ForEach(["General", "Banking", "Government", "Local Services", "Media", "Local Network"],
                    id: \.self) { grp in
              Text(L10n.groupLabel(grp, fa: store.fa)).tag(grp)
            }
          }
          .labelsHidden()
          .frame(width: 135)

          Picker("", selection: $newRuleDNSMode) {
            ForEach(DNSMode.allCases, id: \.self) { mode in
              Text(L10n.dnsModeLabel(mode, fa: store.fa)).tag(mode)
            }
          }
          .labelsHidden()
          .frame(width: 118)
          .help(store.t("حالت DNS برای این قانون", "DNS mode for this rule"))

          Button(store.t("افزودن", "Add")) {
            submitNewRule()
          }
          .buttonStyle(.borderedProminent)
          .tint(.teal)
          .disabled(newRuleTarget.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

          Button {
            discoveryParentRule = nil
            let trimmed = newRuleTarget.trimmingCharacters(in: .whitespacesAndNewlines)
            discoveryInitialURL = trimmed.isEmpty ? nil : trimmed
            showDiscoverySheet = true
          } label: {
            HStack(spacing: 4) {
              Image(systemName: "sparkles")
              Text(store.t("افزودن + کشف وابستگی‌ها", "Add + Discover"))
            }
            .font(.system(size: 12))
          }
          .buttonStyle(.bordered)
        }

        if tempApexActive {
          HStack(spacing: 8) {
            Image(systemName: "record.circle")
              .foregroundColor(.orange)
            Text(
              store.t(
                "قانون موقت مستقیم برای پایش زنده فعال است: \(tempApexDomain ?? "") (با توقف یا بستن پنجره بازگردانده می‌شود)",
                "Temporary direct apex active for live capture: \(tempApexDomain ?? "") (auto-reverts on stop or dismiss)"
              )
            )
            .font(.system(size: 11, weight: .medium))
            Spacer()
          }
          .padding(9)
          .background(Color.orange.opacity(0.12))
          .cornerRadius(8)
        }

        HStack(spacing: 10) {
          Toggle(
            store.t(
              "فقط همین نام دقیق (بدون زیردامنه‌ها و حفظ www)",
              "Exact host only (no subdomains, keep www.)"
            ),
            isOn: $newRuleExactOnly
          )
          .toggleStyle(.checkbox)
          .font(.system(size: 11))
          .foregroundColor(.secondary)

          Spacer()

          Text(
            store.t(
              "پیش‌فرض: دامنه + زیردامنه‌ها (برای دقیق: تیک بالا یا پیشوند =)",
              "Default: Domain + Subdomains (check above or prefix = for Exact Only)"
            )
          )
          .font(.system(size: 11))
          .foregroundColor(.secondary)
        }
      }

      if let err = store.quickAddError {
        Text(err)
          .font(.system(size: 11))
          .foregroundColor(.red)
      }

      AdvisoryBannersView(store: store)

      // Search, Group Filter, Strict Mode & Presets Toggle
      HStack(spacing: 10) {
        HStack(spacing: 6) {
          Image(systemName: "magnifyingglass")
            .foregroundColor(.secondary)
            .font(.system(size: 12))
          TextField(store.t("جست‌وجو در قوانین…", "Search rules…"), text: $store.ruleSearchText)
            .textFieldStyle(.plain)
            .font(.system(size: 12))
          if !store.ruleSearchText.isEmpty {
            Button {
              store.ruleSearchText = ""
            } label: {
              Image(systemName: "xmark.circle.fill")
                .foregroundColor(.secondary)
            }
            .buttonStyle(.plain)
          }
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 5)
        .background(Color.secondary.opacity(0.09))
        .cornerRadius(7)
        .frame(maxWidth: 240)

        ScrollView(.horizontal, showsIndicators: false) {
          HStack(spacing: 6) {
            ForEach(availableGroups, id: \.self) { grp in
              let active = store.selectedRuleGroup == grp
              Button {
                store.selectedRuleGroup = grp
              } label: {
                Text(grp == "ALL" ? store.t("همه", "All") : L10n.groupLabel(grp, fa: store.fa))
                  .font(.system(size: 11, weight: active ? .semibold : .regular))
                  .padding(.horizontal, 9)
                  .padding(.vertical, 4)
                  .background(active ? Color.teal : Color.secondary.opacity(0.1))
                  .foregroundColor(active ? .white : .primary)
                  .cornerRadius(12)
              }
              .buttonStyle(.plain)
            }
          }
        }

        Spacer()

        Button {
          withAnimation(.easeInOut(duration: 0.15)) { store.showPresets.toggle() }
        } label: {
          HStack(spacing: 4) {
            Image(systemName: store.showPresets ? "chevron.down" : (store.fa ? "chevron.left" : "chevron.right"))
              .font(.system(size: 10))
            Text(store.t("بسته‌های آماده", "Preset Packs"))
              .font(.system(size: 12, weight: .medium))
          }
        }
        .buttonStyle(.bordered)
      }

      // Preset Packs Strip
      if store.showPresets {
        ScrollView(.horizontal, showsIndicators: false) {
          HStack(spacing: 10) {
            ForEach(BuiltInPresets.packs) { pack in
              let installed = store.isPackInstalled(pack)
              VStack(alignment: .leading, spacing: 6) {
                HStack {
                  Image(systemName: pack.icon)
                    .foregroundColor(.teal)
                  Text(store.fa ? pack.titleFa : pack.titleEn)
                    .font(.system(size: 12, weight: .semibold))
                  Spacer()
                }
                Text(store.fa ? pack.summaryFa : pack.summaryEn)
                  .font(.system(size: 11))
                  .foregroundColor(.secondary)
                  .lineLimit(2)
                  .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 2)
                HStack {
                  Text(store.t("\(pack.targets.count) مورد", "\(pack.targets.count) rules"))
                    .font(.system(size: 10))
                    .foregroundColor(.secondary)
                  Spacer()
                  Button {
                    if installed {
                      store.removePack(pack)
                    } else {
                      store.installPack(pack)
                    }
                  } label: {
                    Text(
                      installed
                        ? store.t("افزوده شد ✓", "Added ✓")
                        : store.t("افزودن بسته", "Add Pack")
                    )
                    .font(.system(size: 11, weight: .medium))
                  }
                  .buttonStyle(.bordered)
                  .tint(installed ? .green : .teal)
                }
              }
              .padding(10)
              .frame(width: 235, height: 112)
              .background(Color.secondary.opacity(0.08))
              .cornerRadius(10)
            }
          }
        }
      }

      // Rules List
      if filteredRules.isEmpty {
        VStack(spacing: 8) {
          Image(systemName: "globe")
            .font(.system(size: 32))
            .foregroundColor(.secondary)
          Text(
            store.activeProfile.rules.isEmpty
              ? store.t("هنوز هیچ مقصدی اضافه نشده است", "No destinations added yet")
              : store.t("موردی با این فیلتر یافت نشد", "No matching rules")
          )
          .font(.system(size: 14, weight: .medium))
          Text(
            store.t(
              "از نوار بالا دامنه اضافه کنید یا یکی از بسته‌های آماده را بزنید.",
              "Add a domain above or install one of the preset packs."
            )
          )
          .font(.system(size: 12))
          .foregroundColor(.secondary)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
      } else {
        ScrollView {
          LazyVStack(spacing: 6) {
            let effIDs = effectivelyEnabledIDs
            let allRules = store.activeProfile.rules
            ForEach(topLevelRules) { rule in
              let children = RuleCompiler.directChildren(of: rule.id, in: allRules)
              let isExpanded = expandedParentIDs.contains(rule.id)
              VStack(spacing: 4) {
                RuleRowView(
                  store: store,
                  rule: rule,
                  isChildRow: false,
                  effectivelyEnabled: effIDs.contains(rule.id),
                  directChildCount: children.count,
                  isExpanded: isExpanded,
                  onToggleExpand: {
                    if isExpanded {
                      expandedParentIDs.remove(rule.id)
                    } else {
                      expandedParentIDs.insert(rule.id)
                    }
                  },
                  onScanDependencies: {
                    discoveryParentRule = rule
                    discoveryInitialURL = rule.sourceURL
                      ?? "https://\(DomainNormalizer.stripWildcard(rule.target))/"
                    showDiscoverySheet = true
                  },
                  onRequestDelete: {
                    let orphans = store.unsharedOrphans(deleting: rule.id)
                    if orphans.isEmpty {
                      store.deleteRule(id: rule.id)
                    } else {
                      pendingDeleteRule = rule
                      pendingDeleteOrphans = orphans
                    }
                  }
                )

                if isExpanded && !children.isEmpty {
                  ForEach(children) { child in
                    RuleRowView(
                      store: store,
                      rule: child,
                      isChildRow: true,
                      effectivelyEnabled: effIDs.contains(child.id),
                      directChildCount: 0,
                      isExpanded: false,
                      onToggleExpand: {},
                      onScanDependencies: nil,
                      onRequestDelete: {
                        store.deleteRule(id: child.id)
                      }
                    )
                    .padding(.leading, store.fa ? 0 : 28)
                    .padding(.trailing, store.fa ? 28 : 0)
                  }
                }
              }
            }
          }
          .padding(.vertical, 2)
        }
      }

      // Strict Unlisted (Allowlist-Only Mode) Footer Option
      HStack {
        Toggle(
          store.t(
            "مسدودسازی دائمی همه ترافیک خارج از لیست (حالت فقط-لیست‌سفید؛ نیازمند قوانین Force VPN)",
            "Always block ALL unlisted traffic (allowlist-only mode; requires Force VPN rules)"
          ),
          isOn: Binding(
            get: { store.settings.strictUnlisted },
            set: { newValue in
              if newValue && store.enabledVPNRuleCount == 0 {
                showStrictUnlistedAlert = true
              } else {
                store.setStrictUnlisted(newValue)
              }
            }
          )
        )
        .font(.system(size: 12))
        Spacer()
        if store.settings.profiles.count > 1 {
          Button(store.t("حذف این پروفایل", "Delete Profile")) {
            store.deleteSelectedProfile()
          }
          .font(.system(size: 11))
          .foregroundColor(.red)
          .buttonStyle(.borderless)
        }
      }
      }
    }
    .padding(22)
    .alert(
      store.t(
        "هشدار: حالت فقط-لیست‌سفید بدون قانون Force VPN",
        "Warning: Allowlist-Only Mode With No Force VPN Rules"
      ),
      isPresented: $showStrictUnlistedAlert
    ) {
      Button(store.t("رفتن به تنظیمات (Strict Kill-Switch)", "Open Settings (Strict Kill-Switch)")) {
        store.selectedSection = .compatibility
      }
      Button(store.t("فعال‌سازی با مسئولیت خودم", "Enable Anyway"), role: .destructive) {
        store.setStrictUnlisted(true)
      }
      Button(store.t("انصراف", "Cancel"), role: .cancel) {}
    } message: {
      Text(
        store.t(
          "این گزینه تمام وب‌سایت‌ها و اپلیکیشن‌های خارج از لیست را حتی هنگام اتصال VPN مسدود می‌کند. از آنجا که هیچ قانون فعال Force VPN ندارید، دسترسی به سایر سایت‌ها قطع می‌شود. برای محافظت هنگام قطع VPN، از Strict Kill-Switch در بخش تنظیمات استفاده کنید.",
          "This option blocks ALL unlisted websites and apps even while your VPN is connected. Because you have zero enabled Force VPN rules, enabling it can cut off access to the rest of the internet. For VPN-drop protection instead, use Strict Kill-Switch in Settings."
        )
      )
    }
    .sheet(isPresented: $showImportExport) {
      ImportExportSheet(store: store)
    }
    .sheet(isPresented: $showDiscoverySheet) {
      DiscoveryReviewSheet(
        store: store,
        mode: .discover(initialURL: discoveryInitialURL, parentRule: discoveryParentRule),
        tempApexActive: $tempApexActive,
        tempApexDomain: $tempApexDomain
      )
    }
    .sheet(isPresented: $showAuditSheet) {
      DiscoveryReviewSheet(
        store: store,
        mode: .audit,
        tempApexActive: $tempApexActive,
        tempApexDomain: $tempApexDomain
      )
    }
    .confirmationDialog(
      store.t(
        "حذف «\(pendingDeleteRule?.target ?? "")» دارای \(pendingDeleteOrphans.count) وابستگی اختصاصی است",
        "Deleting \"\(pendingDeleteRule?.target ?? "")\" affects \(pendingDeleteOrphans.count) unshared auto-discovered rule(s)"
      ),
      isPresented: Binding(
        get: { pendingDeleteRule != nil },
        set: { if !$0 { pendingDeleteRule = nil; pendingDeleteOrphans = [] } }
      ),
      titleVisibility: .visible
    ) {
      Button(
        store.t(
          "حذف والد و \(pendingDeleteOrphans.count) وابستگی اختصاصی",
          "Delete Parent & \(pendingDeleteOrphans.count) Unshared Children"
        ),
        role: .destructive
      ) {
        if let parent = pendingDeleteRule {
          let orphanIDs = Set(pendingDeleteOrphans.map(\.id))
          var updated = store.activeProfile
          updated.rules.removeAll { $0.id == parent.id || orphanIDs.contains($0.id) }
          updated.rules = RuleGraphValidator.validate(updated.rules).rules
          store.activeProfile = updated
          store.saveSettings()
          Task { await store.applyRulesIfArmed() }
        }
        pendingDeleteRule = nil
        pendingDeleteOrphans = []
      }

      Button(
        store.t(
          "فقط حذف والد (نگهداری وابستگی‌ها)",
          "Delete Parent Only (Keep Children)"
        )
      ) {
        if let parent = pendingDeleteRule {
          let orphanIDs = Set(pendingDeleteOrphans.map(\.id))
          var updated = store.activeProfile
          for idx in updated.rules.indices where orphanIDs.contains(updated.rules[idx].id) {
            updated.rules[idx].independentlyPinned = true
          }
          updated.rules.removeAll { $0.id == parent.id }
          updated.rules = RuleGraphValidator.validate(updated.rules).rules
          store.activeProfile = updated
          store.saveSettings()
          Task { await store.applyRulesIfArmed() }
        }
        pendingDeleteRule = nil
        pendingDeleteOrphans = []
      }

      Button(store.t("انصراف", "Cancel"), role: .cancel) {
        pendingDeleteRule = nil
        pendingDeleteOrphans = []
      }
    }
    .alert(store.t("پروفایل جدید", "New Profile"), isPresented: $showNewProfileAlert) {
      TextField(store.t("نام پروفایل", "Profile name"), text: $newProfileName)
      Button(store.t("ساختن", "Create")) {
        store.createProfile(name: newProfileName)
      }
      Button(store.t("انصراف", "Cancel"), role: .cancel) {}
    }
  }

  private func submitNewRule() {
    if store.addQuickRule(
      rawInput: newRuleTarget,
      action: newRuleAction,
      group: newRuleGroup,
      preserveExact: newRuleExactOnly,
      dnsMode: newRuleDNSMode
    ) {
      newRuleTarget = ""
      newRuleExactOnly = false
      newRuleDNSMode = .auto
    }
  }
}

// MARK: - Per-App VPN Exclusion View (v1.3.0)

private struct ExcludedAppsView: View {
  @ObservedObject var store: Store
  @State private var searchText = ""
  @State private var isDropTargeted = false

  private var addedPathsLower: Set<String> {
    Set(store.activeProfile.excludedApps.map { $0.bundlePath.lowercased() })
  }

  private var filteredDiscovered: [DiscoveredApp] {
    let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    let existing = addedPathsLower
    return store.excludedAppDiscovery.filter { app in
      if existing.contains(app.canonicalPath.lowercased()) { return false }
      guard !q.isEmpty else { return true }
      return app.displayName.lowercased().contains(q)
        || app.bundleID.lowercased().contains(q)
        || app.canonicalPath.lowercased().contains(q)
    }
  }

  private var runningDiscovered: [DiscoveredApp] {
    filteredDiscovered.filter(\.isRunning)
  }

  private var otherDiscovered: [DiscoveredApp] {
    filteredDiscovered.filter { !$0.isRunning }
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      // Toolbar: Search, Refresh, Choose .app…
      HStack(spacing: 8) {
        HStack(spacing: 6) {
          Image(systemName: "magnifyingglass")
            .foregroundColor(.secondary)
            .font(.system(size: 12))
          TextField(
            store.t("جست‌وجو در اپلیکیشن‌ها…", "Search applications…"),
            text: $searchText
          )
          .textFieldStyle(.plain)
          .font(.system(size: 12))
          if !searchText.isEmpty {
            Button {
              searchText = ""
            } label: {
              Image(systemName: "xmark.circle.fill")
                .foregroundColor(.secondary)
            }
            .buttonStyle(.plain)
          }
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 5)
        .background(Color.secondary.opacity(0.09))
        .cornerRadius(7)
        .frame(maxWidth: 260)

        Spacer()

        Button {
          store.refreshDiscoveredApps()
        } label: {
          HStack(spacing: 4) {
            Image(systemName: "arrow.clockwise")
            Text(store.t("بازخوانی", "Refresh"))
          }
          .font(.system(size: 12))
        }
        .buttonStyle(.bordered)

        Button {
          chooseAppBundle { url in
            _ = store.addExcludedApp(url: url)
          }
        } label: {
          HStack(spacing: 4) {
            Image(systemName: "plus.app")
            Text(store.t("انتخاب .app…", "Choose .app…"))
          }
          .font(.system(size: 12, weight: .medium))
        }
        .buttonStyle(.borderedProminent)
        .tint(.teal)
      }

      if let err = store.excludedAppError {
        InfoBanner(color: .red, icon: "exclamationmark.triangle.fill", text: err) {
          store.excludedAppError = nil
        }
      }

      ScrollView {
        VStack(alignment: .leading, spacing: 14) {
          // Added Excluded Apps Section
          VStack(alignment: .leading, spacing: 6) {
            HStack {
              Text(
                store.t(
                  "اپلیکیشن‌های استثناشده (\(store.activeProfile.excludedApps.count)/\(ExcludedAppDTO.maxPerProfile))",
                  "Excluded Apps (\(store.activeProfile.excludedApps.count)/\(ExcludedAppDTO.maxPerProfile))"
                )
              )
              .font(.system(size: 13, weight: .semibold))
              Spacer()
              Text(
                store.t(
                  "می‌توانید فایل .app را به این بخش بکشید و رها کنید",
                  "Drag & drop .app bundles here"
                )
              )
              .font(.system(size: 11))
              .foregroundColor(.secondary)
            }

            if store.activeProfile.excludedApps.isEmpty {
              VStack(spacing: 6) {
                Image(systemName: "app.dashed")
                  .font(.system(size: 24))
                  .foregroundColor(.secondary)
                Text(
                  store.t(
                    "هنوز هیچ اپلیکیشنی استثنا نشده است.",
                    "No excluded apps added yet."
                  )
                )
                .font(.system(size: 12))
                .foregroundColor(.secondary)
              }
              .frame(maxWidth: .infinity)
              .padding(.vertical, 18)
              .background(Color.secondary.opacity(0.05))
              .cornerRadius(9)
            } else {
              LazyVStack(spacing: 6) {
                ForEach(store.activeProfile.excludedApps) { app in
                  ExcludedAppRowView(
                    store: store,
                    app: app,
                    discovered: store.excludedAppDiscovery.first(where: {
                      $0.canonicalPath.lowercased() == app.bundlePath.lowercased()
                    }),
                    onRelink: {
                      chooseAppBundle { url in
                        _ = store.relinkExcludedApp(id: app.id, newURL: url)
                      }
                    }
                  )
                }
              }
            }
          }

          Divider()

          // Running Now Section
          if !runningDiscovered.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
              Text(store.t("در حال اجرا", "Running Now"))
                .font(.system(size: 12, weight: .semibold))
                .foregroundColor(.teal)
              LazyVStack(spacing: 5) {
                ForEach(runningDiscovered) { app in
                  DiscoveredAppRowView(store: store, app: app)
                }
              }
            }
          }

          // Installed Applications Section
          VStack(alignment: .leading, spacing: 6) {
            Text(store.t("اپلیکیشن‌های نصب‌شده", "Installed Applications"))
              .font(.system(size: 12, weight: .semibold))
              .foregroundColor(.secondary)
            if otherDiscovered.isEmpty {
              Text(
                store.excludedAppDiscovery.isEmpty
                  ? store.t("در حال اسکن اپلیکیشن‌ها…", "Scanning applications…")
                  : store.t("مورد دیگری با این فیلتر یافت نشد.", "No other apps match this filter.")
              )
              .font(.system(size: 11))
              .foregroundColor(.secondary)
              .padding(.vertical, 8)
            } else {
              LazyVStack(spacing: 5) {
                ForEach(otherDiscovered) { app in
                  DiscoveredAppRowView(store: store, app: app)
                }
              }
            }
          }
        }
        .padding(.vertical, 2)
      }
      .padding(8)
      .background(
        RoundedRectangle(cornerRadius: 10)
          .fill(isDropTargeted ? Color.teal.opacity(0.08) : Color.clear)
      )
      .overlay(
        RoundedRectangle(cornerRadius: 10)
          .stroke(
            isDropTargeted ? Color.teal : Color.clear,
            style: StrokeStyle(lineWidth: 2, dash: [6, 4])
          )
      )
      .onDrop(of: [UTType.fileURL], isTargeted: $isDropTargeted) { providers in
        handleDrop(providers: providers)
      }
    }
    .onAppear {
      if store.excludedAppDiscovery.isEmpty {
        store.refreshDiscoveredApps()
      }
    }
  }

  private func chooseAppBundle(onSelect: @escaping (URL) -> Void) {
    let panel = NSOpenPanel()
    panel.allowedContentTypes = [.applicationBundle]
    panel.allowsMultipleSelection = false
    panel.canChooseDirectories = false
    panel.canChooseFiles = true
    panel.treatsFilePackagesAsDirectories = false
    panel.directoryURL = URL(fileURLWithPath: "/Applications", isDirectory: true)
    panel.prompt = store.t("انتخاب", "Choose")
    if panel.runModal() == .OK, let url = panel.url {
      onSelect(url)
    }
  }

  private func handleDrop(providers: [NSItemProvider]) -> Bool {
    var handled = false
    for provider in providers where provider.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) {
      handled = true
      provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
        let url: URL?
        if let data = item as? Data {
          url = URL(dataRepresentation: data, relativeTo: nil)
        } else if let nsURL = item as? URL {
          url = nsURL
        } else {
          url = nil
        }
        guard let targetURL = url else { return }
        DispatchQueue.main.async {
          _ = store.addExcludedApp(url: targetURL)
        }
      }
    }
    return handled
  }
}

private struct ExcludedAppRowView: View {
  @ObservedObject var store: Store
  let app: ExcludedAppDTO
  let discovered: DiscoveredApp?
  let onRelink: () -> Void

  private var runtimeStatus: ExcludedAppRuntimeStatus? {
    store.excludedAppStatus(for: app.id)
  }

  private var appIcon: NSImage {
    if let icon = discovered?.icon { return icon }
    let img = NSWorkspace.shared.icon(forFile: app.bundlePath)
    img.size = NSSize(width: 28, height: 28)
    return img
  }

  private var state: ExcludedAppState {
    if let st = runtimeStatus { return st.state }
    return FileManager.default.fileExists(atPath: app.bundlePath) ? .stopped : .missing
  }

  private var pidCount: Int {
    runtimeStatus?.activePIDs.count ?? 0
  }

  private var isElectron: Bool {
    discovered?.isElectronOrChromium ?? false
  }

  private var usesSharedDaemon: Bool {
    if let d = discovered { return d.usesSharedSystemDaemon }
    let id = app.bundleID.lowercased()
    return id == "com.apple.appstore" || id == "com.apple.photos"
      || id == "com.apple.mail" || id == "com.apple.podcasts"
  }

  private var isHeavyBrowser: Bool {
    if let d = discovered { return d.isHeavyBrowser }
    let id = app.bundleID.lowercased()
    return id.contains("chrome") || id.contains("brave") || id.contains("edgemac")
      || id.contains("thebrowser") || id.contains("firefox") || id.contains("opera")
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 5) {
      HStack(spacing: 10) {
        Toggle(
          "",
          isOn: Binding(
            get: { app.enabled },
            set: { enabled in
              var copy = app
              copy.enabled = enabled
              store.updateExcludedApp(copy)
            }
          )
        )
        .labelsHidden()
        .toggleStyle(.switch)
        .scaleEffect(0.8)

        Image(nsImage: appIcon)
          .resizable()
          .frame(width: 26, height: 26)

        VStack(alignment: .leading, spacing: 1) {
          HStack(spacing: 6) {
            Text(app.displayName)
              .font(.system(size: 13, weight: .semibold))
              .foregroundColor(app.enabled ? .primary : .secondary)

            Text(L10n.excludedAppStateLabel(state, pidCount: pidCount, fa: store.fa))
              .font(.system(size: 10, weight: .medium))
              .padding(.horizontal, 6)
              .padding(.vertical, 2)
              .background(stateColor.opacity(0.14))
              .foregroundColor(stateColor)
              .cornerRadius(5)

            if isElectron {
              Text(store.t("شامل Helperها", "Helpers incl."))
                .font(.system(size: 10, weight: .medium))
                .padding(.horizontal, 5)
                .padding(.vertical, 2)
                .background(Color.indigo.opacity(0.12))
                .foregroundColor(.indigo)
                .cornerRadius(5)
            }
          }

          Text(app.bundleID.isEmpty ? app.bundlePath : app.bundleID)
            .font(.system(size: 10.5, design: .monospaced))
            .foregroundColor(.secondary)
            .lineLimit(1)
        }

        Spacer()

        if state == .missing {
          Button(store.t("اتصال مجدد مسیر…", "Relink…")) {
            onRelink()
          }
          .buttonStyle(.bordered)
          .controlSize(.small)
        }

        Picker(
          "",
          selection: Binding(
            get: { app.dnsMode },
            set: { mode in
              var copy = app
              copy.dnsMode = mode
              store.updateExcludedApp(copy)
            }
          )
        ) {
          ForEach(DNSMode.allCases, id: \.self) { mode in
            Text(L10n.dnsModeLabel(mode, fa: store.fa)).tag(mode)
          }
        }
        .labelsHidden()
        .frame(width: 112)
        .help(store.t("حالت DNS برای این اپلیکیشن", "DNS mode for this app"))

        Button {
          store.removeExcludedApp(id: app.id)
        } label: {
          Image(systemName: "trash")
            .foregroundColor(.secondary)
        }
        .buttonStyle(.borderless)
        .help(store.t("حذف", "Remove"))
      }

      if usesSharedDaemon {
        HStack(spacing: 5) {
          Image(systemName: "exclamationmark.triangle.fill")
            .font(.system(size: 10))
            .foregroundColor(.orange)
          Text(L10n.sharedSystemDaemonWarning(fa: store.fa))
            .font(.system(size: 10.5))
            .foregroundColor(.orange)
            .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.leading, 40)
      }

      if isHeavyBrowser {
        Text(L10n.heavyBrowserMTUHint(fa: store.fa))
          .font(.system(size: 10))
          .foregroundColor(.secondary)
          .padding(.leading, 40)
      }

      if let err = runtimeStatus?.lastError, !err.isEmpty {
        Text(err)
          .font(.system(size: 10.5))
          .foregroundColor(.red)
          .padding(.leading, 40)
      }
    }
    .padding(.horizontal, 10)
    .padding(.vertical, 8)
    .background(Color.secondary.opacity(0.06))
    .cornerRadius(8)
  }

  private var stateColor: Color {
    switch state {
    case .running: return .green
    case .stopped: return .secondary
    case .missing: return .orange
    case .rejected: return .red
    }
  }
}

private struct DiscoveredAppRowView: View {
  @ObservedObject var store: Store
  let app: DiscoveredApp

  var body: some View {
    VStack(alignment: .leading, spacing: 4) {
      HStack(spacing: 10) {
        Image(nsImage: app.icon)
          .resizable()
          .frame(width: 24, height: 24)
          .opacity(app.isSelectable ? 1.0 : 0.6)

        VStack(alignment: .leading, spacing: 1) {
          HStack(spacing: 6) {
            Text(app.displayName)
              .font(.system(size: 12.5, weight: .medium))
              .foregroundColor(app.isSelectable ? .primary : .secondary)

            if app.isRunning {
              Text(store.t("در حال اجرا", "Running"))
                .font(.system(size: 9.5, weight: .semibold))
                .padding(.horizontal, 5)
                .padding(.vertical, 1)
                .background(Color.green.opacity(0.14))
                .foregroundColor(.green)
                .cornerRadius(4)
            }

            if app.isElectronOrChromium {
              Text("Helper")
                .font(.system(size: 9.5, weight: .medium))
                .padding(.horizontal, 5)
                .padding(.vertical, 1)
                .background(Color.indigo.opacity(0.12))
                .foregroundColor(.indigo)
                .cornerRadius(4)
            }

            if app.isBlockedSafari {
              HStack(spacing: 3) {
                Image(systemName: "lock.fill")
                  .font(.system(size: 9))
                Text(store.t("غیرقابل انتخاب", "Not Selectable"))
                  .font(.system(size: 9.5, weight: .semibold))
              }
              .padding(.horizontal, 5)
              .padding(.vertical, 1)
              .background(Color.orange.opacity(0.16))
              .foregroundColor(.orange)
              .cornerRadius(4)
            } else if app.isProtectedSystem {
              Text(store.t("محافظت‌شده", "Protected"))
                .font(.system(size: 9.5, weight: .medium))
                .padding(.horizontal, 5)
                .padding(.vertical, 1)
                .background(Color.secondary.opacity(0.14))
                .foregroundColor(.secondary)
                .cornerRadius(4)
            }
          }

          Text(app.bundleID.isEmpty ? app.canonicalPath : app.bundleID)
            .font(.system(size: 10, design: .monospaced))
            .foregroundColor(.secondary)
            .lineLimit(1)
        }

        Spacer()

        if app.isSelectable {
          Button {
            _ = store.addExcludedApp(app)
          } label: {
            Text(store.t("+ استثنا کردن", "+ Exclude"))
              .font(.system(size: 11, weight: .medium))
          }
          .buttonStyle(.bordered)
          .controlSize(.small)
        }
      }

      if app.isBlockedSafari {
        Text(L10n.safariBlockedReason(fa: store.fa))
          .font(.system(size: 10))
          .foregroundColor(.orange)
          .fixedSize(horizontal: false, vertical: true)
          .padding(.leading, 34)
      }
    }
    .padding(.horizontal, 10)
    .padding(.vertical, 6)
    .background(Color.secondary.opacity(app.isSelectable ? 0.04 : 0.06))
    .cornerRadius(7)
  }
}

private struct RuleRowView: View {
  @ObservedObject var store: Store
  let rule: RuleDTO
  var isChildRow: Bool = false
  var effectivelyEnabled: Bool = true
  var directChildCount: Int = 0
  var isExpanded: Bool = false
  var onToggleExpand: () -> Void = {}
  var onScanDependencies: (() -> Void)? = nil
  var onRequestDelete: (() -> Void)? = nil
  @State private var showCDNInfo = false
  @State private var showEditPopover = false
  @State private var editTarget = ""
  @State private var editExactOnly = false
  @State private var editAction: RuleAction = .direct
  @State private var editGroup = "General"
  @State private var editDNSMode: DNSMode = .auto
  @State private var editError: String?

  var body: some View {
    HStack(spacing: 10) {
      if !isChildRow && directChildCount > 0 {
        Button {
          onToggleExpand()
        } label: {
          HStack(spacing: 2) {
            Image(
              systemName: isExpanded
                ? "chevron.down"
                : (store.fa ? "chevron.left" : "chevron.right")
            )
            .font(.system(size: 10, weight: .semibold))
            Text("\(directChildCount)")
              .font(.system(size: 9, weight: .semibold, design: .monospaced))
          }
          .foregroundColor(.teal)
          .padding(.horizontal, 4)
          .padding(.vertical, 2)
          .background(Color.teal.opacity(0.1))
          .cornerRadius(4)
        }
        .buttonStyle(.plain)
        .help(store.t("نمایش یا پنهان‌کردن وابستگی‌ها", "Show or hide direct dependencies"))
      }

      Toggle(
        "",
        isOn: Binding(
          get: { rule.enabled },
          set: { enabled in
            var copy = rule
            copy.enabled = enabled
            store.updateRule(copy)
          }
        )
      )
      .labelsHidden()
      .toggleStyle(.switch)
      .scaleEffect(0.8)

      Text(rule.target)
        .font(.system(size: 13, design: .monospaced))
        .lineLimit(1)
        .truncationMode(.head)
        .textSelection(.enabled)
        .foregroundColor(effectivelyEnabled ? .primary : .secondary)
        .environment(\.layoutDirection, .leftToRight)

      if rule.enabled && !effectivelyEnabled {
        Text(store.t("والد خاموش", "Parent off"))
          .font(.system(size: 9, weight: .medium))
          .padding(.horizontal, 5)
          .padding(.vertical, 1)
          .background(Color.secondary.opacity(0.14))
          .foregroundColor(.secondary)
          .cornerRadius(4)
      }

      // Kind Badge (Domain + Subdomains / Exact Only / *.Subdomain / IP / CIDR)
      if rule.kind == .domain || rule.kind == .exact {
        Button {
          var copy = rule
          copy.kind = (rule.kind == .domain) ? .exact : .domain
          store.updateRule(copy)
        } label: {
          Text(L10n.kindLabel(rule.kind, fa: store.fa))
            .font(.system(size: 10, weight: .medium))
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(kindBadgeColor.opacity(0.14))
            .foregroundColor(kindBadgeColor)
            .cornerRadius(5)
        }
        .buttonStyle(.plain)
        .help(
          store.t(
            "برای تغییر بین «دامنه و زیردامنه‌ها» و «فقط دقیق» کلیک کنید",
            "Click to toggle between Domain + Subdomains and Exact Only"
          )
        )
      } else {
        Text(L10n.kindLabel(rule.kind, fa: store.fa))
          .font(.system(size: 10, weight: .medium))
          .padding(.horizontal, 6)
          .padding(.vertical, 2)
          .background(kindBadgeColor.opacity(0.14))
          .foregroundColor(kindBadgeColor)
          .cornerRadius(5)
      }

      // Shared-CDN Advisory Badge
      if rule.dnsMode != .auto {
        Text(L10n.dnsModeLabel(rule.dnsMode, fa: store.fa))
          .font(.system(size: 10, weight: .medium))
          .padding(.horizontal, 6)
          .padding(.vertical, 2)
          .background((rule.dnsMode == .encrypted ? Color.purple : Color.green).opacity(0.13))
          .foregroundColor(rule.dnsMode == .encrypted ? .purple : .green)
          .cornerRadius(5)
      }

      if SharedCDNAdvisor.isSharedCDNCandidate(rule) {
        Button {
          showCDNInfo.toggle()
        } label: {
          HStack(spacing: 3) {
            Image(systemName: "checkmark.shield")
              .font(.system(size: 10))
            Text(store.t("CDN مشترک (ایمن)", "Shared CDN Safe"))
              .font(.system(size: 10, weight: .medium))
          }
          .padding(.horizontal, 6)
          .padding(.vertical, 2)
          .background(Color.blue.opacity(0.12))
          .foregroundColor(.blue)
          .cornerRadius(5)
        }
        .buttonStyle(.plain)
        .popover(isPresented: $showCDNInfo) {
          Text(
            store.t(
              "این سایت ممکن است پشت CDN مشترک (مثل Cloudflare یا آروان) باشد. DirectRoute فقط همین نام دامنه را مستقیم می‌کند تا سایت‌های دیگر روی همان IP همچنان از VPN عبور کنند.",
              "This domain may use a shared CDN (like Cloudflare). DirectRoute splits by exact hostname/SNI, so other sites sharing the same CDN IP remain safely inside your VPN."
            )
          )
          .font(.system(size: 12))
          .padding(12)
          .frame(width: 280)
          .environment(\.layoutDirection, store.fa ? .rightToLeft : .leftToRight)
        }
      }

      Spacer()

      Text(L10n.groupLabel(rule.group, fa: store.fa))
        .font(.system(size: 11))
        .foregroundColor(.secondary)

      // Action Picker Badge
      Picker(
        "",
        selection: Binding(
          get: { rule.action },
          set: { newAction in
            var copy = rule
            copy.action = newAction
            store.updateRule(copy)
          }
        )
      ) {
        ForEach(RuleAction.allCases, id: \.self) { act in
          Text(L10n.actionLabel(act, fa: store.fa)).tag(act)
        }
      }
      .labelsHidden()
      .frame(width: 102)

      if let onScanDependencies, rule.kind == .domain || rule.kind == .exact {
        Button {
          onScanDependencies()
        } label: {
          HStack(spacing: 3) {
            Image(systemName: "sparkle.magnifyingglass")
              .font(.system(size: 10))
            Text(store.t("اسکن وابستگی‌ها", "Scan"))
              .font(.system(size: 10, weight: .medium))
          }
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
        .help(store.t("کشف وابستگی‌های این دامنه", "Discover dependencies for this rule"))
      }

      Button {
        editTarget = rule.target
        editExactOnly = (rule.kind == .exact)
        editAction = rule.action
        editGroup = rule.group
        editDNSMode = rule.dnsMode
        editError = nil
        showEditPopover = true
      } label: {
        Image(systemName: "pencil")
          .foregroundColor(.secondary)
      }
      .buttonStyle(.borderless)
      .help(store.t("ویرایش قانون", "Edit rule"))
      .popover(isPresented: $showEditPopover) {
        VStack(alignment: .leading, spacing: 10) {
          Text(store.t("ویرایش قانون", "Edit Rule"))
            .font(.system(size: 13, weight: .semibold))

          TextField(store.t("دامنه یا IP", "Domain or IP"), text: $editTarget)
            .textFieldStyle(.roundedBorder)
            .font(.system(size: 12, design: .monospaced))

          Toggle(
            store.t("فقط همین نام دقیق", "Exact host only"),
            isOn: $editExactOnly
          )
          .toggleStyle(.checkbox)
          .font(.system(size: 12))

          HStack(spacing: 8) {
            Picker("", selection: $editAction) {
              ForEach(RuleAction.allCases, id: \.self) { act in
                Text(L10n.actionLabel(act, fa: store.fa)).tag(act)
              }
            }
            .labelsHidden()
            .frame(width: 110)

            Picker("", selection: $editGroup) {
              ForEach(
                ["General", "Banking", "Government", "Local Services", "Media", "Local Network"],
                id: \.self
              ) { grp in
                Text(L10n.groupLabel(grp, fa: store.fa)).tag(grp)
              }
            }
            .labelsHidden()
            .frame(width: 130)
          }

          HStack(spacing: 8) {
            Text(store.t("حالت DNS:", "DNS Mode:"))
              .font(.system(size: 12))
              .foregroundColor(.secondary)
            Picker("", selection: $editDNSMode) {
              ForEach(DNSMode.allCases, id: \.self) { mode in
                Text(L10n.dnsModeLabel(mode, fa: store.fa)).tag(mode)
              }
            }
            .labelsHidden()
            .frame(maxWidth: .infinity)
          }

          if let editError {
            Text(editError)
              .font(.system(size: 11))
              .foregroundColor(.red)
          }

          HStack {
            Spacer()
            Button(store.t("انصراف", "Cancel")) {
              showEditPopover = false
            }
            .buttonStyle(.bordered)

            Button(store.t("ذخیره", "Save")) {
              guard let parsed = RuleTargetNormalizer.parse(editTarget, preserveExact: editExactOnly)
              else {
                editError = store.t("نشانی واردشده معتبر نیست.", "Invalid domain, URL, or IP.")
                return
              }
              var copy = rule
              copy.target = parsed.target
              copy.kind = parsed.kind
              copy.action = editAction
              copy.group = editGroup
              copy.dnsMode = editDNSMode
              store.updateRule(copy)
              showEditPopover = false
            }
            .buttonStyle(.borderedProminent)
            .tint(.teal)
          }
        }
        .padding(12)
        .frame(width: 290)
        .environment(\.layoutDirection, store.fa ? .rightToLeft : .leftToRight)
      }

      Button {
        if let onRequestDelete {
          onRequestDelete()
        } else {
          store.deleteRule(id: rule.id)
        }
      } label: {
        Image(systemName: "trash")
          .foregroundColor(.secondary)
      }
      .buttonStyle(.borderless)
      .help(store.t("حذف", "Remove"))
    }
    .padding(.horizontal, 10)
    .padding(.vertical, 7)
    .background(Color.secondary.opacity(0.06))
    .cornerRadius(8)
  }

  private var kindBadgeColor: Color {
    switch rule.kind {
    case .domain:
      return .teal
    case .exact:
      return .orange
    case .wildcard:
      return .indigo
    case .ip, .cidr:
      return .secondary
    }
  }
}

private struct ImportExportSheet: View {
  @ObservedObject var store: Store
  @Environment(\.dismiss) private var dismiss

  @State private var mode = 0  // 0 = Import, 1 = Export
  @State private var textBuffer = ""
  @State private var feedback: String?

  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack {
        Text(store.t("ورود و خروجی گروهی قوانین", "Bulk Import & Export"))
          .font(.system(size: 17, weight: .bold))
        Spacer()
        Picker("", selection: $mode) {
          Text(store.t("ورود فهرست", "Import")).tag(0)
          Text(store.t("خروجی فهرست", "Export")).tag(1)
        }
        .pickerStyle(.segmented)
        .frame(width: 200)
        .onChange(of: mode) { newMode in
          if newMode == 1 {
            textBuffer = store.exportPlainText()
          } else {
            textBuffer = ""
          }
          feedback = nil
        }
      }

      Text(
        mode == 0
          ? store.t(
            "در هر خط یک دامنه، لینک (https://...)، دامنه دقیق (=host)، زیردامنه (*.example.com)، IP یا JSON قرار دهید:",
            "Paste one domain, URL, =exact host, *.wildcard, IP/CIDR per line, or JSON rules:"
          )
          : store.t(
            "می‌توانید فهرست زیر را به صورت متن یا JSON کپی کنید:",
            "Copy your rules below as plain text or JSON:"
          )
      )
      .font(.system(size: 12))
      .foregroundColor(.secondary)

      TextEditor(text: $textBuffer)
        .font(.system(size: 12, design: .monospaced))
        .padding(6)
        .background(Color(NSColor.textBackgroundColor))
        .cornerRadius(8)
        .overlay(
          RoundedRectangle(cornerRadius: 8)
            .stroke(Color.secondary.opacity(0.25), lineWidth: 1)
        )

      if let feedback {
        Text(feedback)
          .font(.system(size: 12))
          .foregroundColor(.teal)
      }

      HStack {
        if mode == 1 {
          Button(store.t("نمایش JSON", "Format as JSON")) {
            textBuffer = store.exportJSON()
          }
          .buttonStyle(.bordered)
          Button(store.t("کپی در کلیپ‌بورد", "Copy to Clipboard")) {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(textBuffer, forType: .string)
            feedback = store.t("در کلیپ‌بورد کپی شد.", "Copied to clipboard.")
          }
          .buttonStyle(.bordered)
        } else {
          Button(store.t("افزودن قوانین", "Import Rules")) {
            let res = store.importBulk(text: textBuffer)
            feedback = store.t(
              "\(res.added) قانون اضافه شد (\(res.skipped) مورد تکراری یا نامعتبر رد شد).",
              "Added \(res.added) rule(s) (\(res.skipped) duplicate or invalid skipped).")
          }
          .buttonStyle(.borderedProminent)
          .tint(.teal)
          .disabled(textBuffer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }

        Spacer()

        Button(store.t("بستن", "Done")) {
          dismiss()
        }
        .buttonStyle(.bordered)
      }
    }
    .padding(20)
    .frame(width: 540, height: 420)
    .environment(\.layoutDirection, store.fa ? .rightToLeft : .leftToRight)
  }
}

// MARK: - Section 3: Compatibility & Guides

private struct CompatibilitySectionView: View {
  @ObservedObject var store: Store
  @State private var copiedHint: String?
  @State private var proxyPortInput = ""
  @State private var customDoHURLInput = ""
  @State private var customDoTHostInput = ""
  @State private var customDoHBootstrapIPInput = ""
  @State private var advancedValidationError: String?
  @State private var advancedSavedHint: String?
  @State private var newVPNBypassInput = ""

  var body: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 18) {
        VStack(alignment: .leading, spacing: 3) {
          Text(store.t("تنظیمات عمومی و سازگاری سیستم", "General Settings & Compatibility"))
            .font(.system(size: 22, weight: .bold))
          Text(
            store.t(
              "تنظیمات راه‌اندازی خودکار، فایروال Little Snitch، مرورگرها و Kill-Switch.",
              "Startup behavior, Little Snitch 6 guidance, browser Secure DNS, and VPN kill-switches."
            )
          )
          .font(.system(size: 13))
          .foregroundColor(.secondary)
        }

        // 0. General Startup & Login Settings Card
        VStack(alignment: .leading, spacing: 12) {
          HStack(spacing: 8) {
            Image(systemName: "gearshape.2.fill")
              .font(.system(size: 18))
              .foregroundColor(.teal)
            Text(store.t("راه‌اندازی و ورود به سیستم", "Startup & Login Behavior"))
              .font(.system(size: 15, weight: .semibold))
          }

          HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
              Text(
                store.t(
                  "اجرای خودکار هنگام ورود به مک (در نوار منو)",
                  "Launch DirectRoute at macOS login (Menu Bar)"
                )
              )
              .font(.system(size: 13, weight: .medium))
              Text(
                store.t(
                  "DirectRoute هنگام ورود به حساب مک به‌صورت بی‌صدا در نوار منو باز می‌شود و پنجره اصلی مزاحم کار شما نمی‌شود.",
                  "Starts DirectRoute quietly in the menu bar when macOS logs in without popping open the main window."
                )
              )
              .font(.system(size: 11))
              .foregroundColor(.secondary)
              .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            Toggle(
              "",
              isOn: Binding(
                get: { store.settings.launchAtLogin },
                set: { store.setLaunchAtLogin($0) }
              )
            )
            .toggleStyle(.switch)
            .labelsHidden()
          }

          Divider()

          HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
              Text(
                store.t(
                  "روشن شدن خودکار هنگام باز شدن برنامه",
                  "Automatically turn DirectRoute ON on launch"
                )
              )
              .font(.system(size: 13, weight: .medium))
              Text(
                store.t(
                  "به‌محض اجرا، تفکیک آماده به کار می‌شود؛ حتی اگر VPN هنوز متصل نباشد در حالت انتظار می‌ماند و با اتصال VPN فوراً فعال می‌شود.",
                  "Arms DirectRoute automatically whenever the app starts — even before VPN connects, waiting in standby and splitting the instant VPN connects."
                )
              )
              .font(.system(size: 11))
              .foregroundColor(.secondary)
              .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            Toggle(
              "",
              isOn: Binding(
                get: { store.settings.autoEnableOnLaunch },
                set: { store.setAutoEnableOnLaunch($0) }
              )
            )
            .toggleStyle(.switch)
            .labelsHidden()
          }
        }
        .padding(16)
        .background(Color.secondary.opacity(0.08))
        .cornerRadius(12)

        // 1. Little Snitch 6 Onboarding Card
        VStack(alignment: .leading, spacing: 10) {
          HStack {
            Image(systemName: "shield.lefthalf.filled")
              .font(.system(size: 18))
              .foregroundColor(.teal)
            Text(store.t("راهنمای یک‌مرحله‌ای Little Snitch 6", "Little Snitch 6 One-Step Onboarding"))
              .font(.system(size: 15, weight: .semibold))
            Spacer()
            StatusPill(
              label: store.effectiveLittleSnitchDetected
                ? store.t("Little Snitch شناسایی شد", "Detected")
                : store.t("نصب نشده / غیرفعال", "Not Detected"),
              color: store.effectiveLittleSnitchDetected ? .teal : .secondary
            )
          }

          Text(
            store.t(
              "اگر از فایروال Little Snitch استفاده می‌کنید، در اولین اتصال ممکن است درباره دو ابزار داخلی DirectRoute سؤال بپرسد. یک‌بار برای همیشه اجازه «Allow Any Connection» را بزنید تا برنامه‌های دیگر شما با هویت خودشان عبور کنند:",
              "If you use Little Snitch, it may prompt once for DirectRoute's two internal components. Click Allow Any Connection once so all your apps route cleanly:"
            )
          )
          .font(.system(size: 12))
          .foregroundColor(.secondary)
          .fixedSize(horizontal: false, vertical: true)

          HStack(spacing: 10) {
            HelperPathCard(
              name: "direct-egress",
              path: "/Library/PrivilegedHelperTools/direct-egress",
              role: store.t("ارسال اتصال‌های مستقیم (روی اینترنت اصلی)",
                            "Direct local connections (via en0/Wi-Fi)"),
              fa: store.fa
            ) {
              copyToPasteboard("/Library/PrivilegedHelperTools/direct-egress")
            }
            HelperPathCard(
              name: "directrouted",
              path: "/Library/PrivilegedHelperTools/co.directroute.daemon",
              role: store.t("موتور اصلی، DNS و مسیر VPN",
                            "Core router, local DNS & VPN path"),
              fa: store.fa
            ) {
              copyToPasteboard("/Library/PrivilegedHelperTools/co.directroute.daemon")
            }
          }

          if let copiedHint {
            Text(copiedHint)
              .font(.system(size: 11))
              .foregroundColor(.teal)
          }
        }
        .padding(16)
        .background(Color.secondary.opacity(0.08))
        .cornerRadius(12)

        // 2. Browser Secure DNS (DoH) Toggle & Guide
        VStack(alignment: .leading, spacing: 10) {
          HStack {
            Image(systemName: "globe")
              .font(.system(size: 18))
              .foregroundColor(.blue)
            Text(store.t("تنظیم DNS امن مرورگرها (DoH)", "Browser Secure DNS (DoH) Compatibility"))
              .font(.system(size: 15, weight: .semibold))
            Spacer()
            Toggle(
              "",
              isOn: Binding(
                get: { store.settings.blockDoH },
                set: { store.setBlockDoH($0) }
              )
            )
            .toggleStyle(.switch)
            .labelsHidden()
          }

          Text(
            store.t(
              "وقتی این گزینه روشن باشد، مرورگرهایی مانند Chrome، Brave و Firefox به‌طور خودکار نام سایت‌ها را با DirectRoute هماهنگ می‌کنند تا هیچ سایت مستقیمی اشتباهی به VPN نرود.",
              "When enabled, browsers using Automatic Secure DNS fall back cleanly to DirectRoute's local DNS so rules apply accurately."
            )
          )
          .font(.system(size: 12))
          .foregroundColor(.secondary)
          .fixedSize(horizontal: false, vertical: true)

          Text(
            store.t(
              "نکته: اگر در تنظیمات Chrome یا Firefox به‌صورت دستی یک DNS خاص انتخاب کرده‌اید، آن را روی حالت پیش‌فرض سیستم (Automatic / OS Default) بگذارید.",
              "Tip: If you manually selected a custom DoH provider in Chrome or Firefox settings, switch it back to Automatic / OS Default."
            )
          )
          .font(.system(size: 11))
          .foregroundColor(.secondary)
          .padding(10)
          .frame(maxWidth: .infinity, alignment: .leading)
          .background(Color(NSColor.controlBackgroundColor))
          .cornerRadius(8)
        }
        .padding(16)
        .background(Color.secondary.opacity(0.08))
        .cornerRadius(12)

        // 3. PF Kill-Switch Status Badge
        VStack(alignment: .leading, spacing: 10) {
          HStack {
            Image(systemName: "lock.shield")
              .font(.system(size: 18))
              .foregroundColor(.orange)
            Text(store.t("سازگاری با Kill-Switch فایروال (pf)", "VPN Kill-Switch (pf) Coordination"))
              .font(.system(size: 15, weight: .semibold))
            Spacer()
            StatusPill(
              label: pfBadgeTitle,
              color: store.daemonStatus.pfAnchorInstalled ? .teal : (store.daemonStatus.pfActive ? .orange : .secondary)
            )
          }

          Text(
            store.t(
              "برنامه‌هایی مثل AmneziaVPN هنگام فعال بودن Kill-Switch قوانین فایروال سیستم (pf) را قفل می‌کنند. DirectRoute به‌صورت خودکار این حالت را تشخیص داده و فقط برای دامنه‌های مستقیم مجاز استثنا ایجاد می‌کند.",
              "VPNs like AmneziaVPN lock down the system firewall (pf) when Kill-Switch is on. DirectRoute detects this automatically and adds a safe exception only for your Direct list."
            )
          )
          .font(.system(size: 12))
          .foregroundColor(.secondary)
          .fixedSize(horizontal: false, vertical: true)
        }
        .padding(16)
        .background(Color.secondary.opacity(0.08))
        .cornerRadius(12)

        // 4. v1.2.0 Kill-Switch, Quit Behavior & Custom Endpoints Card
        VStack(alignment: .leading, spacing: 12) {
          HStack(spacing: 8) {
            Image(systemName: "lock.app.dashed")
              .font(.system(size: 18))
              .foregroundColor(.purple)
            Text(
              store.t(
                "گزینه‌های پیشرفته (Kill-Switch، خروج، Proxy و DoH/DoT)",
                "Advanced (Kill-Switch, Quit Behavior, Proxy & DoH/DoT)"
              )
            )
            .font(.system(size: 15, weight: .semibold))
          }

          HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
              Text(store.t("Kill-Switch سخت‌گیرانه (Strict Kill-Switch)", "Strict Kill-Switch"))
                .font(.system(size: 13, weight: .medium))
              Text(L10n.strictKillSwitchDescription(fa: store.fa))
              .font(.system(size: 11))
              .foregroundColor(.secondary)
              .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            Toggle(
              "",
              isOn: Binding(
                get: { store.settings.strictKillSwitch },
                set: { store.setStrictKillSwitch($0) }
              )
            )
            .toggleStyle(.switch)
            .labelsHidden()
          }

          if store.isStrictKillSwitchActive {
            Button {
              Task { await store.emergencyDisarm() }
            } label: {
              HStack(spacing: 6) {
                Image(systemName: "shield.slash.fill")
                Text(store.t("غیرفعال‌سازی اضطراری (Emergency Disarm)", "Emergency Disarm"))
              }
              .font(.system(size: 12, weight: .semibold))
            }
            .buttonStyle(.borderedProminent)
            .tint(.red)
          }

          Divider()

          HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
              Text(
                store.t(
                  "نگه داشتن سرویس پس‌زمینه پس از بستن برنامه",
                  "Keep Daemon Armed on Quit"
                )
              )
              .font(.system(size: 13, weight: .medium))
              Text(
                store.t(
                  "به‌صورت پیش‌فرض با خروج از DirectRoute تفکیک ترافیک بلافاصله غیرفعال (Disarm) می‌شود. با روشن کردن این گزینه، سرویس فعال باقی می‌ماند.",
                  "By default, quitting DirectRoute immediately disarms splitting. Enable this to leave the daemon running after quit."
                )
              )
              .font(.system(size: 11))
              .foregroundColor(.secondary)
              .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            Toggle(
              "",
              isOn: Binding(
                get: { store.settings.keepDaemonOnQuit },
                set: { store.setKeepDaemonOnQuit($0) }
              )
            )
            .toggleStyle(.switch)
            .labelsHidden()
          }

          Divider()

          VStack(alignment: .leading, spacing: 8) {
            Text(
              store.t(
                "پورت Proxy سفارشی و DNS رمزنگاری‌شدهٔ دلخواه (اختیاری)",
                "Custom Proxy Port & Encrypted DNS Overrides (Optional)"
              )
            )
            .font(.system(size: 13, weight: .medium))

            HStack(spacing: 10) {
              VStack(alignment: .leading, spacing: 3) {
                Text(store.t("پورت Proxy محلی (1–65535)", "Custom Proxy Port (1–65535)"))
                  .font(.system(size: 11))
                  .foregroundColor(.secondary)
                TextField("e.g. 10808", text: $proxyPortInput)
                  .textFieldStyle(.roundedBorder)
                  .font(.system(size: 12, design: .monospaced))
              }
              .frame(width: 180)

              VStack(alignment: .leading, spacing: 3) {
                Text(store.t("آدرس IP بوت‌استرپ DoH/DoT", "DoH/DoT Bootstrap IP"))
                  .font(.system(size: 11))
                  .foregroundColor(.secondary)
                TextField("e.g. 1.1.1.1", text: $customDoHBootstrapIPInput)
                  .textFieldStyle(.roundedBorder)
                  .font(.system(size: 12, design: .monospaced))
              }
            }

            VStack(alignment: .leading, spacing: 3) {
              Text(store.t("آدرس DoH سفارشی (فقط https://)", "Custom DoH URL (https:// only)"))
                .font(.system(size: 11))
                .foregroundColor(.secondary)
              TextField("https://dns.example.com/dns-query", text: $customDoHURLInput)
                .textFieldStyle(.roundedBorder)
                .font(.system(size: 12, design: .monospaced))
            }

            VStack(alignment: .leading, spacing: 3) {
              Text(store.t("میزبان DoT سفارشی", "Custom DoT Host"))
                .font(.system(size: 11))
                .foregroundColor(.secondary)
              TextField("dns.example.com", text: $customDoTHostInput)
                .textFieldStyle(.roundedBorder)
                .font(.system(size: 12, design: .monospaced))
            }

            if let err = advancedValidationError {
              Text(err)
                .font(.system(size: 11))
                .foregroundColor(.red)
            } else if let saved = advancedSavedHint {
              Text(saved)
                .font(.system(size: 11))
                .foregroundColor(.teal)
            }

            HStack {
              Button(store.t("ذخیره و اعمال", "Save & Apply")) {
                saveAdvancedSettings()
              }
              .buttonStyle(.borderedProminent)
              .tint(.teal)

              Button(store.t("پاک‌کردن مقادیر سفارشی", "Clear Overrides")) {
                proxyPortInput = ""
                customDoHURLInput = ""
                customDoTHostInput = ""
                customDoHBootstrapIPInput = ""
                advancedValidationError = nil
                store.setCustomProxyPort(nil)
                store.setCustomDoHURL(nil)
                store.setCustomDoTHost(nil)
                store.setCustomDoHBootstrapIP(nil)
                advancedSavedHint = store.t("مقادیر سفارشی پاک شدند.", "Custom overrides cleared.")
              }
              .buttonStyle(.bordered)
            }
          }
        }
        .padding(16)
        .background(Color.secondary.opacity(0.08))
        .cornerRadius(12)

        // 5. v1.2.1 VPN Server Bypass Domains Card
        VStack(alignment: .leading, spacing: 10) {
          HStack {
            Image(systemName: "checkmark.shield.fill")
              .font(.system(size: 18))
              .foregroundColor(.teal)
            Text(
              store.t(
                "دامنه‌های معاف سرور VPN (ضدقفل اتصال)",
                "VPN Server Bypass Domains (Anti-Lockout)"
              )
            )
            .font(.system(size: 15, weight: .semibold))
            Spacer()
            Button {
              Task { await store.rescanVPNBypassDomains() }
            } label: {
              HStack(spacing: 4) {
                Image(systemName: "arrow.clockwise")
                Text(store.t("اسکن پروفایل‌ها", "Rescan Profiles"))
              }
              .font(.system(size: 11))
            }
            .buttonStyle(.bordered)
          }

          Text(
            store.t(
              "این دامنه‌ها حتی در حالت Fail-Closed / Strict Kill-Switch پاسخ IP واقعی می‌گیرند و فقط برای پروسه‌های تأییدشدهٔ VPN روی en0 عبور می‌کنند (مرورگرها نمی‌توانند از آن سوءاستفاده کنند).",
              "These domains always receive Real IPs even in Fail-Closed / Strict Kill-Switch and bypass exclusively for verified VPN processes on en0 (browsers cannot abuse them)."
            )
          )
          .font(.system(size: 12))
          .foregroundColor(.secondary)
          .fixedSize(horizontal: false, vertical: true)

          HStack(spacing: 8) {
            TextField(
              store.t("مثال: vpn.example.com", "e.g. vpn.example.com"),
              text: $newVPNBypassInput
            )
            .textFieldStyle(.roundedBorder)
            .font(.system(size: 12, design: .monospaced))
            .onSubmit {
              if store.addVPNBypassDomain(newVPNBypassInput) {
                newVPNBypassInput = ""
              }
            }

            Button(store.t("افزودن", "Add")) {
              if store.addVPNBypassDomain(newVPNBypassInput) {
                newVPNBypassInput = ""
              }
            }
            .buttonStyle(.borderedProminent)
            .tint(.teal)
            .disabled(newVPNBypassInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
          }

          if let err = store.vpnBypassError {
            Text(err)
              .font(.system(size: 11))
              .foregroundColor(.red)
          }

          if store.hasCompletedVPNBypassScan && !store.lastVPNBypassScanOK {
            HStack(spacing: 6) {
              Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 11))
                .foregroundColor(.orange)
              Text(
                store.t(
                  "دسترسی به برخی پوشه‌های پروفایل VPN ممکن نبود؛ کش قبلی سیستم حفظ شده است.",
                  "Some VPN profile directories were unreadable (permission denied); the daemon cache was preserved."
                )
              )
              .font(.system(size: 11))
              .foregroundColor(.orange)
              .fixedSize(horizontal: false, vertical: true)
            }
          }

          if !store.settings.vpnBypassDomains.isEmpty {
            VStack(alignment: .leading, spacing: 4) {
              Text(store.t("افزوده‌شده توسط کاربر:", "User-defined:"))
                .font(.system(size: 11, weight: .medium))
                .foregroundColor(.secondary)
              ForEach(store.settings.vpnBypassDomains, id: \.self) { domain in
                HStack {
                  Text(domain)
                    .font(.system(size: 12, design: .monospaced))
                  Spacer()
                  Button {
                    store.removeVPNBypassDomain(domain)
                  } label: {
                    Image(systemName: "trash")
                      .foregroundColor(.secondary)
                  }
                  .buttonStyle(.borderless)
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(Color(NSColor.controlBackgroundColor))
                .cornerRadius(6)
              }
            }
          }

          if !store.discoveredVPNBypassDomains.isEmpty {
            VStack(alignment: .leading, spacing: 4) {
              Text(store.t("شناسایی‌شده خودکار از پروفایل‌های VPN:", "Auto-discovered from VPN profiles:"))
                .font(.system(size: 11, weight: .medium))
                .foregroundColor(.secondary)
              ForEach(store.discoveredVPNBypassDomains, id: \.self) { domain in
                HStack(spacing: 6) {
                  Image(systemName: "sparkles")
                    .font(.system(size: 10))
                    .foregroundColor(.teal)
                  Text(domain)
                    .font(.system(size: 12, design: .monospaced))
                  Spacer()
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(Color.teal.opacity(0.08))
                .cornerRadius(6)
              }
            }
          }
        }
        .padding(16)
        .background(Color.secondary.opacity(0.08))
        .cornerRadius(12)
      }
      .padding(22)
    }
    .onAppear {
      proxyPortInput = store.settings.customProxyPort.map(String.init) ?? ""
      customDoHURLInput = store.settings.customDoHURL ?? ""
      customDoTHostInput = store.settings.customDoTHost ?? ""
      customDoHBootstrapIPInput = store.settings.customDoHBootstrapIP ?? ""
    }
  }

  private func saveAdvancedSettings() {
    advancedValidationError = nil
    advancedSavedHint = nil

    let portTrimmed = proxyPortInput.trimmingCharacters(in: .whitespacesAndNewlines)
    var parsedPort: Int? = nil
    if !portTrimmed.isEmpty {
      guard let p = Int(portTrimmed), (1...65535).contains(p) else {
        advancedValidationError = store.t(
          "پورت Proxy باید عددی بین ۱ تا ۶۵۵۳۵ باشد.",
          "Custom Proxy Port must be a number between 1 and 65535."
        )
        return
      }
      parsedPort = p
    }

    let urlTrimmed = customDoHURLInput.trimmingCharacters(in: .whitespacesAndNewlines)
    if !urlTrimmed.isEmpty && !urlTrimmed.lowercased().hasPrefix("https://") {
      advancedValidationError = store.t(
        "آدرس DoH باید با https:// شروع شود.",
        "Custom DoH URL must start with https://."
      )
      return
    }

    store.setCustomProxyPort(parsedPort)
    store.setCustomDoHURL(urlTrimmed.isEmpty ? nil : urlTrimmed)
    store.setCustomDoTHost(customDoTHostInput)
    store.setCustomDoHBootstrapIP(customDoHBootstrapIPInput)
    advancedSavedHint = store.t(
      "تنظیمات پیشرفته ذخیره و به سرویس پس‌زمینه ارسال شد.",
      "Advanced settings saved and synced to the background service."
    )
  }

  private var pfBadgeTitle: String {
    if !store.daemonReachable {
      return store.t("در انتظار سرویس", "Service Offline")
    }
    if store.daemonStatus.pfAnchorInstalled {
      return store.t("استثنای امن فعال", "Safe Bypass Active")
    }
    if store.daemonStatus.pfActive {
      return store.t("فایروال pf فعال", "pf Firewall Active")
    }
    return store.t("غیرفعال / عادی", "Inactive")
  }

  private func copyToPasteboard(_ path: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(path, forType: .string)
    copiedHint = store.t("مسیر در کلیپ‌بورد کپی شد: \(path)", "Copied path: \(path)")
  }
}

private struct HelperPathCard: View {
  let name: String
  let path: String
  let role: String
  let fa: Bool
  let onCopy: () -> Void

  var body: some View {
    VStack(alignment: .leading, spacing: 6) {
      HStack {
        Text(name)
          .font(.system(size: 13, weight: .semibold, design: .monospaced))
        Spacer()
        Button(action: onCopy) {
          Image(systemName: "doc.on.doc")
            .font(.system(size: 11))
        }
        .buttonStyle(.borderless)
        .help(L10n.t(fa, "کپی مسیر", "Copy path"))
      }
      Text(role)
        .font(.system(size: 11))
        .foregroundColor(.secondary)
      Text(path)
        .font(.system(size: 10, design: .monospaced))
        .foregroundColor(.secondary)
        .textSelection(.enabled)
    }
    .padding(10)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(Color(NSColor.controlBackgroundColor))
    .cornerRadius(8)
  }
}

// MARK: - Section 4: Diagnostics & Uninstall

private struct DiagnosticsSectionView: View {
  @ObservedObject var store: Store

  @State private var showUninstallConfirm = false
  @State private var removeUserData = false
  @State private var copiedLogsNotice = false

  private var filteredLogs: [DaemonLogEntry] {
    guard store.logLevelFilter != "ALL" else { return store.logs }
    return store.logs.filter { $0.level.uppercased() == store.logLevelFilter }
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      HStack {
        VStack(alignment: .leading, spacing: 2) {
          Text(store.t("عیب‌یابی، گزارش‌ها و حذف نصب", "Diagnostics & Uninstall"))
            .font(.system(size: 22, weight: .bold))
          Text(
            store.t(
              "مشاهده وضعیت فنی سرویس پس‌زمینه، گزارش رخدادها و حذف کامل از سیستم.",
              "Inspect background service health, live logs, or cleanly uninstall DirectRoute."
            )
          )
          .font(.system(size: 12))
          .foregroundColor(.secondary)
        }
        Spacer()
        Button {
          Task {
            await store.refreshStatus()
            await store.fetchLogs()
          }
        } label: {
          HStack(spacing: 5) {
            Image(systemName: "arrow.clockwise")
            Text(store.t("به‌روزرسانی", "Refresh"))
          }
          .font(.system(size: 12))
        }
        .buttonStyle(.bordered)
      }

      // Daemon Health Summary Grid
      LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible()), GridItem(.flexible())],
                spacing: 10) {
        HealthStatTile(
          label: store.t("وضعیت سرویس", "Daemon"),
          value: store.daemonReachable
            ? (store.daemonStatus.daemonVersion ?? store.t("متصل", "Connected"))
            : store.t("آفلاین", "Offline")
        )
        HealthStatTile(
          label: store.t("تونل مجازی", "Virtual Interface"),
          value: store.daemonStatus.utunName ?? "—"
        )
        HealthStatTile(
          label: store.t("بازه DNS داخلی", "DNS Pool"),
          value: store.daemonStatus.fakeIPRange ?? "—"
        )
      }

      // Live Excluded App Processes Card
      if !store.activeProfile.excludedApps.isEmpty {
        VStack(alignment: .leading, spacing: 8) {
          HStack {
            Text(store.t("پردازش‌های اپلیکیشن‌های استثناشده", "Excluded App Processes"))
              .font(.system(size: 13, weight: .semibold))
            Spacer()
            Text(
              store.t(
                "\(store.runningExcludedAppCount) از \(store.activeProfile.excludedApps.count) در حال اجرا",
                "\(store.runningExcludedAppCount) of \(store.activeProfile.excludedApps.count) running"
              )
            )
            .font(.system(size: 11))
            .foregroundColor(.secondary)
          }

          VStack(spacing: 5) {
            ForEach(store.activeProfile.excludedApps) { app in
              let st = store.excludedAppStatus(for: app.id)
              let state = st?.state ?? .stopped
              let pids = st?.activePIDs ?? []
              let flows = st?.directFlows ?? 0
              let hits = st?.mruHits ?? 0
              let misses = st?.mruMisses ?? 0
              let total = hits + misses
              let hitRate = total > 0 ? String(format: "%.0f%%", (Double(hits) / Double(total)) * 100.0) : "—"

              VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                  Circle()
                    .fill(excludedStateColor(state))
                    .frame(width: 7, height: 7)
                  Text(app.displayName)
                    .font(.system(size: 12, weight: .medium))
                  Text(L10n.excludedAppStateLabel(state, pidCount: pids.count, fa: store.fa))
                    .font(.system(size: 10))
                    .foregroundColor(excludedStateColor(state))
                  Spacer()
                  if !pids.isEmpty {
                    Text("PIDs: \(pids.prefix(4).map(String.init).joined(separator: ", "))\(pids.count > 4 ? "…" : "")")
                      .font(.system(size: 10, design: .monospaced))
                      .foregroundColor(.secondary)
                  }
                  Text("Flows: \(flows)")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(.secondary)
                  Text("MRU: \(hitRate)")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(.secondary)
                }
                if let err = st?.lastError, !err.isEmpty {
                  Text(err)
                    .font(.system(size: 10))
                    .foregroundColor(.red)
                    .padding(.leading, 15)
                }
              }
              .padding(.horizontal, 8)
              .padding(.vertical, 5)
              .background(Color(NSColor.controlBackgroundColor))
              .cornerRadius(6)
            }
          }
        }
        .padding(12)
        .background(Color.secondary.opacity(0.08))
        .cornerRadius(10)
      }

      // Logs Toolbar
      HStack(spacing: 10) {
        Text(store.t("گزارش‌های زنده", "Live Logs"))
          .font(.system(size: 14, weight: .semibold))

        Picker("", selection: $store.logLevelFilter) {
          Text(store.t("همه", "All")).tag("ALL")
          Text("INFO").tag("INFO")
          Text("WARN").tag("WARN")
          Text("ERROR").tag("ERROR")
        }
        .pickerStyle(.segmented)
        .frame(width: 240)

        Spacer()

        if copiedLogsNotice {
          Text(store.t("کپی شد", "Copied"))
            .font(.system(size: 11))
            .foregroundColor(.teal)
        }

        Button {
          let dump = filteredLogs.map {
            "\($0.timestamp) [\($0.level)] [\($0.component)] \($0.message)"
          }.joined(separator: "\n")
          NSPasteboard.general.clearContents()
          NSPasteboard.general.setString(dump, forType: .string)
          copiedLogsNotice = true
        } label: {
          HStack(spacing: 4) {
            Image(systemName: "doc.on.doc")
            Text(store.t("کپی گزارش", "Copy Logs"))
          }
          .font(.system(size: 11))
        }
        .buttonStyle(.bordered)
        .disabled(filteredLogs.isEmpty)
      }

      // Logs Viewer
      Group {
        if store.logsLoading && store.logs.isEmpty {
          HStack {
            ProgressView()
            Text(store.t("در حال دریافت گزارش‌ها…", "Loading logs…"))
              .font(.system(size: 12))
              .foregroundColor(.secondary)
          }
          .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if let logsErr = store.logsError, store.logs.isEmpty {
          VStack(spacing: 6) {
            Image(systemName: "doc.text")
              .font(.system(size: 26))
              .foregroundColor(.secondary)
            Text(logsErr)
              .font(.system(size: 12))
              .foregroundColor(.secondary)
          }
          .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if filteredLogs.isEmpty {
          Text(store.t("گزارشی برای نمایش وجود ندارد.", "No log entries yet."))
            .font(.system(size: 12))
            .foregroundColor(.secondary)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
          ScrollView {
            LazyVStack(alignment: .leading, spacing: 4) {
              ForEach(filteredLogs) { entry in
                HStack(alignment: .top, spacing: 8) {
                  Text(entry.timestamp)
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(.secondary)
                  Text(entry.level)
                    .font(.system(size: 10, weight: .semibold, design: .monospaced))
                    .foregroundColor(logColor(entry.level))
                    .frame(width: 44, alignment: .leading)
                  Text("[\(entry.component)]")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(.secondary)
                  Text(entry.message)
                    .font(.system(size: 11, design: .monospaced))
                    .textSelection(.enabled)
                  Spacer(minLength: 0)
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
              }
            }
          }
          .background(Color(NSColor.textBackgroundColor))
          .cornerRadius(8)
          .overlay(
            RoundedRectangle(cornerRadius: 8)
              .stroke(Color.secondary.opacity(0.2), lineWidth: 1)
          )
          .environment(\.layoutDirection, .leftToRight)
        }
      }

      // 1-Click Uninstall Card
      VStack(alignment: .leading, spacing: 10) {
        HStack {
          VStack(alignment: .leading, spacing: 3) {
            Text(store.t("حذف نصب و بازگردانی کامل شبکه", "Uninstall & Restore Network"))
              .font(.system(size: 14, weight: .semibold))
              .foregroundColor(.red)
            Text(
              store.t(
                "سرویس پس‌زمینه، مسیرهای مجازی و تنظیمات سیستم را به‌طور کامل پاک می‌کند.",
                "Cleanly removes the background daemon, helper tools, and restores all system network routes."
              )
            )
            .font(.system(size: 12))
            .foregroundColor(.secondary)
          }
          Spacer()
          Button {
            showUninstallConfirm = true
          } label: {
            Text(store.t("حذف کامل DirectRoute", "Uninstall DirectRoute"))
              .font(.system(size: 12, weight: .semibold))
          }
          .buttonStyle(.borderedProminent)
          .tint(.red)
          .disabled(store.busy || !store.daemonReachable)
        }

        Toggle(
          store.t("فهرست قوانین و تنظیمات من هم پاک شود", "Also remove my saved rules and settings"),
          isOn: $removeUserData
        )
        .font(.system(size: 12))

        if let notice = store.uninstalledNotice {
          Text(notice)
            .font(.system(size: 12))
            .foregroundColor(.teal)
        }
      }
      .padding(14)
      .background(Color.red.opacity(0.06))
      .cornerRadius(12)
    }
    .padding(22)
    .onAppear {
      Task { await store.fetchLogs() }
    }
    .alert(
      store.t("تأیید حذف نصب DirectRoute", "Confirm Uninstall"),
      isPresented: $showUninstallConfirm
    ) {
      Button(store.t("حذف نصب", "Uninstall"), role: .destructive) {
        Task { await store.performUninstall(removeUserData: removeUserData) }
      }
      Button(store.t("انصراف", "Cancel"), role: .cancel) {}
    } message: {
      Text(
        store.t(
          "سرویس پس‌زمینه DirectRoute متوقف و از سیستم حذف می‌شود و تنظیمات شبکه به حالت عادی برمی‌گردد.",
          "This will stop and remove the DirectRoute background service and restore your Mac's default network routes."
        )
      )
    }
  }

  private func logColor(_ level: String) -> Color {
    switch level.uppercased() {
    case "ERROR", "ERR": return .red
    case "WARN", "WARNING": return .orange
    default: return .teal
    }
  }

  private func excludedStateColor(_ state: ExcludedAppState) -> Color {
    switch state {
    case .running: return .green
    case .stopped: return .secondary
    case .missing: return .orange
    case .rejected: return .red
    }
  }
}

// MARK: - Shared Reusable UI Components

private struct StatusPill: View {
  let label: String
  let color: Color

  var body: some View {
    HStack(spacing: 5) {
      Circle()
        .fill(color)
        .frame(width: 7, height: 7)
      Text(label)
        .font(.system(size: 11, weight: .semibold))
    }
    .padding(.horizontal, 9)
    .padding(.vertical, 4)
    .background(color.opacity(0.14))
    .foregroundColor(color)
    .cornerRadius(12)
  }
}

private struct DetailMetricCard: View {
  let title: String
  let value: String
  let subtitle: String
  let icon: String
  let accent: Color

  var body: some View {
    HStack(spacing: 12) {
      ZStack {
        RoundedRectangle(cornerRadius: 9)
          .fill(accent.opacity(0.14))
          .frame(width: 36, height: 36)
        Image(systemName: icon)
          .font(.system(size: 16))
          .foregroundColor(accent)
      }
      VStack(alignment: .leading, spacing: 2) {
        Text(title)
          .font(.system(size: 11))
          .foregroundColor(.secondary)
        Text(value)
          .font(.system(size: 15, weight: .semibold))
        Text(subtitle)
          .font(.system(size: 11))
          .foregroundColor(.secondary)
      }
      Spacer()
    }
    .padding(12)
    .background(Color.secondary.opacity(0.08))
    .cornerRadius(10)
  }
}

private struct HealthStatTile: View {
  let label: String
  let value: String

  var body: some View {
    VStack(alignment: .leading, spacing: 3) {
      Text(label)
        .font(.system(size: 11))
        .foregroundColor(.secondary)
      Text(value)
        .font(.system(size: 13, weight: .semibold, design: .monospaced))
        .textSelection(.enabled)
    }
    .padding(10)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(Color.secondary.opacity(0.08))
    .cornerRadius(8)
  }
}

private struct AdvisoryBannersView: View {
  @ObservedObject var store: Store

  var body: some View {
    Group {
      if store.settings.strictUnlisted || (store.daemonReachable && store.daemonStatus.strictUnlisted) {
        HStack(alignment: .center, spacing: 10) {
          Image(systemName: "exclamationmark.triangle.fill")
            .foregroundColor(.red)
          Text(
            store.t(
              "حالت فقط-لیست‌سفید (strictUnlisted) فعال است: تمام ترافیک خارج از لیست حتی هنگام اتصال VPN مسدود می‌شود.",
              "Allowlist-only mode (strictUnlisted) is ON: ALL unlisted websites and apps are blocked even while VPN is connected."
            )
          )
          .font(.system(size: 12, weight: .semibold))
          .foregroundColor(.red)
          .fixedSize(horizontal: false, vertical: true)
          Spacer()
          Button {
            store.setStrictUnlisted(false)
          } label: {
            Text(store.t("خاموش کردن", "Turn Off"))
              .font(.system(size: 11, weight: .semibold))
          }
          .buttonStyle(.borderedProminent)
          .tint(.red)
          .controlSize(.small)
        }
        .padding(12)
        .background(Color.red.opacity(0.12))
        .cornerRadius(10)
      }

      if store.daemonReachable, let alert = store.daemonStatus.vpnBlockAlert {
        VStack(alignment: .leading, spacing: 8) {
          HStack(alignment: .top, spacing: 10) {
            Image(systemName: "exclamationmark.octagon.fill")
              .foregroundColor(.red)
            VStack(alignment: .leading, spacing: 2) {
              Text(
                store.t(
                  "هشدار Watchdog: اتصال مجدد VPN مسدود شده است",
                  "Watchdog Alert: VPN Reconnect Is Blocked"
                )
              )
              .font(.system(size: 12, weight: .semibold))
              .foregroundColor(.red)
              let target = alert.domain ?? alert.dstIP ?? store.t("سرور VPN", "VPN server")
              let proc = alert.procPath.map { ($0 as NSString).lastPathComponent } ?? store.t("پروسس VPN", "VPN process")
              let reason = alert.reason ?? store.t("اتصال مکرراً مسدود شد", "repeatedly blocked")
              Text(
                store.t(
                  "پروسس \(proc) هنگام اتصال به \(target) مسدود شد (\(reason)).",
                  "Process \(proc) was blocked connecting to \(target) (\(reason))."
                )
              )
              .font(.system(size: 12))
              .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
          }

          HStack(spacing: 8) {
            if let domain = alert.domain, !domain.isEmpty {
              Button {
                Task { await store.exemptDomainAndRetry(domain) }
              } label: {
                Text(
                  store.t(
                    "معاف کردن این دامنه و تلاش مجدد",
                    "Exempt Domain & Retry"
                  )
                )
                .font(.system(size: 11, weight: .semibold))
              }
              .buttonStyle(.borderedProminent)
              .tint(.teal)
            }

            Button {
              Task { await store.pauseKillSwitch(durationSeconds: 60) }
            } label: {
              Text(L10n.reconnectVPNButtonLabel(fa: store.fa))
                .font(.system(size: 11, weight: .medium))
            }
            .buttonStyle(.bordered)

            Button {
              store.openDiagnostics()
            } label: {
              Text(store.t("مشاهده جزئیات فنی", "View Diagnostics"))
                .font(.system(size: 11))
            }
            .buttonStyle(.borderless)
          }
        }
        .padding(12)
        .background(Color.red.opacity(0.11))
        .cornerRadius(10)
      }

      if store.daemonReachable && store.daemonStatus.reconnectPauseActive {
        InfoBanner(
          color: .orange,
          icon: "clock.arrow.circlepath",
          text: L10n.reconnectPauseActiveMessage(
            remainingSec: store.daemonStatus.reconnectPauseRemainingSec,
            fa: store.fa
          )
        )
      }

      if store.daemonReachable && store.daemonStatus.vpnStalled {
        HStack(alignment: .center, spacing: 10) {
          Image(systemName: "exclamationmark.triangle.fill")
            .foregroundColor(.orange)
          Text(L10n.vpnStalledAdvisory(fa: store.fa))
            .font(.system(size: 12, weight: .medium))
            .fixedSize(horizontal: false, vertical: true)
          Spacer()
          if !store.daemonStatus.reconnectPauseActive {
            Button {
              Task { await store.pauseKillSwitch(durationSeconds: 60) }
            } label: {
              Text(L10n.reconnectVPNButtonLabel(fa: store.fa))
                .font(.system(size: 11, weight: .medium))
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
          }
        }
        .padding(12)
        .background(Color.orange.opacity(0.14))
        .cornerRadius(10)
      }

      if store.daemonReachable && store.daemonStatus.transitionGraceActive {
        InfoBanner(
          color: .orange,
          icon: "arrow.triangle.2.circlepath",
          text: store.t(
            "پنجرهٔ انتقال VPN فعال است (حالت Fail-Closed). جریان‌های مستقیم حفظ شده‌اند و اتصال مجدد VPN مجاز است.",
            "VPN transition grace window active (fail-closed). Direct flows stay alive and VPN reconnect is exempted."
          )
        )
      }

      if store.daemonReachable && store.daemonStatus.encryptedDNSDegraded {
        InfoBanner(
          color: .red,
          icon: "exclamationmark.shield.fill",
          text: store.daemonStatus.dnsWarning
            ?? store.t(
              "هشدار: تمام سرویس‌های DNS رمزنگاری‌شده (DoH/DoT) موقتاً در دسترس نیستند.",
              "Warning: All encrypted DNS resolvers (DoH/DoT) are currently degraded."
            )
        )
      } else if store.daemonReachable, let warn = store.daemonStatus.dnsWarning, !warn.isEmpty {
        InfoBanner(
          color: .orange,
          icon: "exclamationmark.triangle.fill",
          text: warn
        )
      }

      if let dnsWarning = store.dnsPoisoningNotice {
        InfoBanner(
          color: .orange,
          icon: "exclamationmark.triangle.fill",
          text: dnsWarning
        ) {
          store.dismissDNSPoisoningNotice()
        }
      }

      if let browserNote = store.browserRefreshNotice {
        InfoBanner(
          color: .blue,
          icon: "arrow.clockwise.circle.fill",
          text: browserNote
        ) {
          store.browserRefreshNotice = nil
        }
      }
    }
  }
}

private struct InfoBanner: View {
  let color: Color
  let icon: String
  let text: String
  var onDismiss: (() -> Void)? = nil

  var body: some View {
    HStack(spacing: 10) {
      Image(systemName: icon)
        .foregroundColor(color)
      Text(text)
        .font(.system(size: 12))
        .fixedSize(horizontal: false, vertical: true)
      Spacer()
      if let onDismiss {
        Button(action: onDismiss) {
          Image(systemName: "xmark")
            .font(.system(size: 11))
            .foregroundColor(.secondary)
        }
        .buttonStyle(.plain)
      }
    }
    .padding(12)
    .background(color.opacity(0.1))
    .cornerRadius(10)
  }
}
