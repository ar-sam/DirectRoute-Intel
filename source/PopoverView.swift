import SwiftUI

private struct PopoverHeightKey: PreferenceKey {
  static var defaultValue: CGFloat = 0
  static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) {
    let next = nextValue()
    if next > 0 { value = next }
  }
}

struct PopoverView: View {
  @ObservedObject var store: Store
  let onOpenMainWindow: () -> Void
  let onQuitApp: () -> Void
  var onEmergencyDisarm: () -> Void = {}
  var onContentHeightChange: () -> Void = {}

  @State private var quickAddExactOnly = false
  @State private var quickAddDNSMode: DNSMode = .auto

  var body: some View {
    VStack(alignment: .leading, spacing: 13) {
      // Header
      HStack(spacing: 10) {
        ZStack {
          RoundedRectangle(cornerRadius: 8)
            .fill(statusColor.opacity(0.16))
            .frame(width: 32, height: 32)
          Image(systemName: statusGlyphName)
            .font(.system(size: 16, weight: .semibold))
            .foregroundColor(statusColor)
        }
        VStack(alignment: .leading, spacing: 1) {
          Text("DirectRoute")
            .font(.system(size: 15, weight: .semibold))
          Text(store.t("مسیریابی هوشمند ترافیک", "Smart Split Routing"))
            .font(.system(size: 11))
            .foregroundColor(.secondary)
        }
        Spacer()
        Button {
          store.setLanguage(persian: !store.fa)
        } label: {
          Text(store.fa ? "EN" : "فا")
            .font(.system(size: 11, weight: .semibold))
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(Color.secondary.opacity(0.14))
            .cornerRadius(6)
        }
        .buttonStyle(.plain)
        .help(store.t("تغییر زبان به انگلیسی", "Switch to Persian"))
      }

      // Status Pill + 1-Click Master Switch
      HStack(spacing: 12) {
        VStack(alignment: .leading, spacing: 5) {
          HStack(spacing: 6) {
            Circle()
              .fill(statusColor)
              .frame(width: 8, height: 8)
            Text(statusTitle)
              .font(.system(size: 13, weight: .semibold))
              .foregroundColor(statusColor)
          }
          Text(statusSubtitle)
            .font(.system(size: 11))
            .foregroundColor(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        }
        Spacer()
        Toggle(
          "",
          isOn: Binding(
            get: { store.isArmed },
            set: { newValue in
              Task {
                if newValue {
                  await store.enableSplitting()
                } else {
                  await store.disableSplitting()
                }
              }
            }
          )
        )
        .toggleStyle(.switch)
        .labelsHidden()
        .disabled(store.busy || !store.daemonReachable)
      }
      .padding(12)
      .background(Color.secondary.opacity(0.08))
      .cornerRadius(10)

      // Strict Unlisted (Allowlist-Only) Active Warning Banner
      if store.settings.strictUnlisted || (store.daemonReachable && store.daemonStatus.strictUnlisted) {
        HStack(alignment: .top, spacing: 7) {
          Image(systemName: "exclamationmark.triangle.fill")
            .font(.system(size: 12))
            .foregroundColor(.red)
            .padding(.top, 1)
          VStack(alignment: .leading, spacing: 5) {
            Text(
              store.t(
                "حالت فقط-لیست‌سفید فعال است: همه سایت‌ها و اپلیکیشن‌های خارج از لیست حتی با VPN متصل مسدود می‌شوند.",
                "Allowlist-only mode is ON: ALL unlisted websites and apps are blocked even while VPN is connected."
              )
            )
            .font(.system(size: 10.5, weight: .semibold))
            .foregroundColor(.red)
            .fixedSize(horizontal: false, vertical: true)

            Button {
              store.setStrictUnlisted(false)
            } label: {
              Text(store.t("خاموش کردن", "Turn Off"))
                .font(.system(size: 10.5, weight: .semibold))
            }
            .buttonStyle(.borderedProminent)
            .tint(.red)
            .controlSize(.small)
          }
          Spacer(minLength: 0)
        }
        .padding(9)
        .background(Color.red.opacity(0.12))
        .cornerRadius(8)
      }

      // Watchdog VPN Block Alert Banner (R6)
      if store.daemonReachable, let alert = store.daemonStatus.vpnBlockAlert {
        VStack(alignment: .leading, spacing: 7) {
          HStack(alignment: .top, spacing: 6) {
            Image(systemName: "exclamationmark.octagon.fill")
              .font(.system(size: 12))
              .foregroundColor(.red)
              .padding(.top, 1)
            VStack(alignment: .leading, spacing: 2) {
              Text(
                store.t(
                  "هشدار قفل شدن اتصال VPN",
                  "VPN Reconnect Blocked Alert"
                )
              )
              .font(.system(size: 11, weight: .semibold))
              .foregroundColor(.red)
              Text(vpnBlockSummary(alert))
                .font(.system(size: 10.5))
                .foregroundColor(.primary)
                .fixedSize(horizontal: false, vertical: true)
            }
          }

          VStack(spacing: 5) {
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
                .font(.system(size: 10.5, weight: .semibold))
                .frame(maxWidth: .infinity)
              }
              .buttonStyle(.borderedProminent)
              .tint(.teal)
              .controlSize(.small)
            }

            HStack(spacing: 6) {
              Button {
                Task { await store.pauseKillSwitch(durationSeconds: 60) }
              } label: {
                Text(L10n.reconnectVPNButtonLabel(fa: store.fa))
                  .font(.system(size: 10.5, weight: .medium))
                  .frame(maxWidth: .infinity)
              }
              .buttonStyle(.bordered)
              .controlSize(.small)

              Button {
                store.openDiagnostics()
                onOpenMainWindow()
              } label: {
                Text(store.t("جزئیات فنی", "View Diagnostics"))
                  .font(.system(size: 10.5))
              }
              .buttonStyle(.borderless)
            }
          }
        }
        .padding(9)
        .background(Color.red.opacity(0.11))
        .cornerRadius(8)
      }

      // Q4 Active ReconnectPause Countdown Banner
      if store.daemonReachable && store.daemonStatus.reconnectPauseActive {
        PopoverStaticNoticeCard(
          color: .orange,
          icon: "clock.arrow.circlepath",
          text: L10n.reconnectPauseActiveMessage(
            remainingSec: store.daemonStatus.reconnectPauseRemainingSec,
            fa: store.fa
          )
        )
      }

      // Q4 Advisory-only VPN Stalled Warning Banner (never treated as fail-closed)
      if store.daemonReachable && store.daemonStatus.vpnStalled {
        VStack(alignment: .leading, spacing: 6) {
          HStack(alignment: .top, spacing: 7) {
            Image(systemName: "exclamationmark.triangle.fill")
              .font(.system(size: 11))
              .foregroundColor(.orange)
              .padding(.top, 1)
            Text(L10n.vpnStalledAdvisory(fa: store.fa))
              .font(.system(size: 11, weight: .medium))
              .foregroundColor(.primary)
              .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
          }
          if !store.daemonStatus.reconnectPauseActive {
            Button {
              Task { await store.pauseKillSwitch(durationSeconds: 60) }
            } label: {
              Text(L10n.reconnectVPNButtonLabel(fa: store.fa))
                .font(.system(size: 10.5, weight: .medium))
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
          }
        }
        .padding(9)
        .background(Color.orange.opacity(0.14))
        .cornerRadius(8)
      }

      // Transition / Encrypted DNS Degraded / Warning Banners
      if store.daemonReachable && store.daemonStatus.transitionGraceActive {
        PopoverStaticNoticeCard(
          color: .orange,
          icon: "arrow.triangle.2.circlepath",
          text: store.t(
            "پنجرهٔ انتقال VPN فعال است (حالت Fail-Closed). جریان‌های مستقیم حفظ شده‌اند و اتصال مجدد VPN مجاز است.",
            "VPN transition grace window active (fail-closed). Direct flows stay alive and VPN reconnect is exempted."
          )
        )
      }

      if store.daemonReachable && store.daemonStatus.encryptedDNSDegraded {
        PopoverStaticNoticeCard(
          color: .red,
          icon: "exclamationmark.shield.fill",
          text: store.daemonStatus.dnsWarning
            ?? store.t(
              "هشدار: تمام سرویس‌های DNS رمزنگاری‌شده (DoH/DoT) موقتاً در دسترس نیستند.",
              "Warning: All encrypted DNS resolvers (DoH/DoT) are currently degraded."
            )
        )
      } else if store.daemonReachable, let warn = store.daemonStatus.dnsWarning, !warn.isEmpty {
        PopoverStaticNoticeCard(
          color: .orange,
          icon: "exclamationmark.triangle.fill",
          text: warn
        )
      }

      // Emergency Disarm Button (when strictKillSwitch is active)
      if store.isStrictKillSwitchActive {
        Button {
          onEmergencyDisarm()
        } label: {
          HStack(spacing: 6) {
            Image(systemName: "shield.slash.fill")
              .font(.system(size: 12))
            Text(
              store.t(
                "غیرفعال‌سازی اضطراری (Emergency Disarm)",
                "Emergency Disarm (Strict Kill-Switch)"
              )
            )
            .font(.system(size: 11, weight: .semibold))
            Spacer()
          }
          .padding(.horizontal, 10)
          .padding(.vertical, 7)
          .background(Color.red.opacity(0.14))
          .foregroundColor(.red)
          .cornerRadius(8)
        }
        .buttonStyle(.plain)
      }

      // Active VPN & Rule Count Badges
      HStack(spacing: 8) {
        HStack(spacing: 5) {
          Image(systemName: store.effectiveVPN.kind == .none ? "wifi.slash" : "lock.shield")
            .font(.system(size: 11))
            .foregroundColor(store.effectiveVPN.kind == .none ? .secondary : .teal)
          Text(L10n.vpnKindLabel(store.effectiveVPN.kind, fa: store.fa))
            .font(.system(size: 11, weight: .medium))
          if let port = store.effectiveVPN.proxyPort {
            Text(":\(port)")
              .font(.system(size: 10, design: .monospaced))
              .foregroundColor(.secondary)
          } else if let iface = store.effectiveVPN.interfaceName {
            Text("· \(iface)")
              .font(.system(size: 10, design: .monospaced))
              .foregroundColor(.secondary)
          }
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 5)
        .background(Color.secondary.opacity(0.09))
        .cornerRadius(7)

        if store.effectiveVPN.killSwitchActive || store.isStrictKillSwitchActive {
          HStack(spacing: 4) {
            Image(systemName: "shield.fill")
              .font(.system(size: 10))
            Text(store.isStrictKillSwitchActive ? "Strict KS" : "Kill-Switch")
              .font(.system(size: 10, weight: .medium))
          }
          .foregroundColor(store.isStrictKillSwitchActive ? .red : .orange)
          .padding(.horizontal, 7)
          .padding(.vertical, 5)
          .background((store.isStrictKillSwitchActive ? Color.red : Color.orange).opacity(0.12))
          .cornerRadius(7)
        }

        Spacer()

        Text(
          store.t(
            "\(store.enabledRuleCount) قانون فعال",
            "\(store.enabledRuleCount) active rules"
          )
        )
        .font(.system(size: 11, weight: .medium))
        .foregroundColor(.secondary)
        .padding(.horizontal, 8)
        .padding(.vertical, 5)
        .background(Color.secondary.opacity(0.09))
        .cornerRadius(7)
      }

      if store.daemonReachable && (store.daemonStatus.vpnStalled || store.daemonStatus.reconnectPauseActive) {
        HStack(spacing: 6) {
          if store.daemonStatus.vpnStalled {
            HStack(spacing: 4) {
              Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 10))
              Text(L10n.vpnStalledBadgeLabel(fa: store.fa))
                .font(.system(size: 10, weight: .medium))
            }
            .foregroundColor(.orange)
            .padding(.horizontal, 7)
            .padding(.vertical, 4)
            .background(Color.orange.opacity(0.14))
            .cornerRadius(7)
          }
          if store.daemonStatus.reconnectPauseActive {
            HStack(spacing: 4) {
              Image(systemName: "clock.arrow.circlepath")
                .font(.system(size: 10))
              Text(
                L10n.reconnectPauseBadgeLabel(
                  remainingSec: store.daemonStatus.reconnectPauseRemainingSec,
                  fa: store.fa
                )
              )
              .font(.system(size: 10, weight: .medium))
            }
            .foregroundColor(.orange)
            .padding(.horizontal, 7)
            .padding(.vertical, 4)
            .background(Color.orange.opacity(0.14))
            .cornerRadius(7)
          }
          Spacer()
        }
      }

      if !store.activeProfile.excludedApps.isEmpty {
        HStack(spacing: 6) {
          Image(systemName: "app.badge.checkmark")
            .font(.system(size: 11))
            .foregroundColor(.teal)
          Text(
            store.t(
              "\(store.activeProfile.excludedApps.count) اپ استثناشده · \(store.runningExcludedAppCount) در حال اجرا",
              "\(store.activeProfile.excludedApps.count) excluded apps · \(store.runningExcludedAppCount) running"
            )
          )
          .font(.system(size: 11, weight: .medium))
          .foregroundColor(.primary)
          Spacer()
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 5)
        .background(Color.teal.opacity(0.09))
        .cornerRadius(7)
      }

      // Quick + Add Domain
      VStack(alignment: .leading, spacing: 6) {
        HStack(spacing: 6) {
          TextField(
            store.t("+ افزودن دامنه یا لینک (مثال: digikala.com)", "+ Add domain or URL (e.g. example.com)"),
            text: $store.quickAddInput
          )
          .textFieldStyle(.roundedBorder)
          .font(.system(size: 12))
          .onSubmit {
            if store.addQuickRule(preserveExact: quickAddExactOnly, dnsMode: quickAddDNSMode) {
              quickAddExactOnly = false
              quickAddDNSMode = .auto
            }
          }

          Button {
            if store.addQuickRule(preserveExact: quickAddExactOnly, dnsMode: quickAddDNSMode) {
              quickAddExactOnly = false
              quickAddDNSMode = .auto
            }
          } label: {
            Image(systemName: "plus")
              .font(.system(size: 12, weight: .semibold))
          }
          .buttonStyle(.borderedProminent)
          .tint(.teal)
          .disabled(store.quickAddInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }

        HStack(spacing: 8) {
          Toggle(
            store.t("فقط نام دقیق", "Exact only"),
            isOn: $quickAddExactOnly
          )
          .toggleStyle(.checkbox)
          .font(.system(size: 11))
          .foregroundColor(.secondary)

          Spacer()

          Picker("", selection: $quickAddDNSMode) {
            ForEach(DNSMode.allCases, id: \.self) { mode in
              Text(L10n.dnsModeLabel(mode, fa: store.fa)).tag(mode)
            }
          }
          .labelsHidden()
          .pickerStyle(.menu)
          .controlSize(.small)
          .frame(width: 118)
          .help(store.t("حالت DNS برای این قانون", "DNS mode for this rule"))
        }

        if let err = store.quickAddError {
          Text(err)
            .font(.system(size: 11))
            .foregroundColor(.red)
        }
      }

      if let banner = store.displayedErrorBanner ?? (!store.daemonReachable ? store.daemonErrorMessage : nil) {
        Text(banner)
          .font(.system(size: 11))
          .foregroundColor(store.daemonReachable ? .red : .secondary)
          .fixedSize(horizontal: false, vertical: true)
      }

      if let dnsWarning = store.dnsPoisoningNotice {
        PopoverNoticeCard(
          color: .orange,
          icon: "exclamationmark.triangle.fill",
          text: dnsWarning
        ) {
          store.dismissDNSPoisoningNotice()
        }
      }

      if let browserNote = store.browserRefreshNotice {
        PopoverNoticeCard(
          color: .blue,
          icon: "arrow.clockwise.circle.fill",
          text: browserNote
        ) {
          store.browserRefreshNotice = nil
        }
      }

      Divider()

      // Footer Actions
      HStack {
        Button {
          onOpenMainWindow()
        } label: {
          HStack(spacing: 5) {
            Image(systemName: "macwindow")
            Text(store.t("باز کردن DirectRoute", "Open DirectRoute"))
          }
          .font(.system(size: 12, weight: .medium))
        }
        .buttonStyle(.bordered)

        Spacer()

        Button {
          Task { await store.refreshStatus() }
        } label: {
          Image(systemName: "arrow.clockwise")
            .font(.system(size: 12))
        }
        .buttonStyle(.borderless)
        .help(store.t("به‌روزرسانی وضعیت", "Refresh status"))

        Button {
          onQuitApp()
        } label: {
          Text(store.t("بستن برنامه", "Quit"))
            .font(.system(size: 12))
            .foregroundColor(.secondary)
        }
        .buttonStyle(.borderless)
      }
    }
    .padding(16)
    .frame(width: 356)
    .background(
      RoundedRectangle(cornerRadius: 12, style: .continuous)
        .fill(Color(NSColor.windowBackgroundColor))
    )
    .overlay(
      RoundedRectangle(cornerRadius: 12, style: .continuous)
        .stroke(Color.primary.opacity(0.12), lineWidth: 1)
    )
    .background(
      GeometryReader { geo in
        Color.clear.preference(key: PopoverHeightKey.self, value: geo.size.height)
      }
    )
    .onPreferenceChange(PopoverHeightKey.self) { _ in
      onContentHeightChange()
    }
    .environment(\.layoutDirection, store.fa ? .rightToLeft : .leftToRight)
  }

  private var statusGlyphName: String {
    if !store.daemonReachable { return "arrow.triangle.branch" }
    if store.daemonStatus.state == .error { return "exclamationmark.triangle" }
    if store.isTransitioningOrRetrying { return "arrow.triangle.2.circlepath" }
    return "arrow.triangle.branch"
  }

  private var statusColor: Color {
    if !store.daemonReachable { return .secondary }
    if store.daemonStatus.transitionGraceActive { return .orange }
    switch store.daemonStatus.state {
    case .armed:
      return .teal
    case .reconciling, .retrying:
      return .orange
    case .error:
      return .red
    case .standby, .quiesced:
      return store.isArmed ? .teal : .secondary
    }
  }

  private var statusTitle: String {
    if !store.daemonReachable {
      return store.t("سرویس پس‌زمینه آماده نیست", "Background Service Offline")
    }
    if store.daemonStatus.state == .error {
      return store.t("نیازمند بررسی", "Attention Needed")
    }
    if store.daemonStatus.transitionGraceActive {
      return store.t("در حال انتقال VPN…", "Transitioning VPN…")
    }
    if store.daemonStatus.state == .retrying {
      return store.t("تلاش مجدد برای اتصال…", "Retrying…")
    }
    if store.daemonStatus.state == .reconciling {
      return store.t("در حال همگام‌سازی شبکه…", "Reconciling Network…")
    }
    if store.daemonStatus.state == .quiesced {
      return store.t("در حالت خواب سیستم", "Paused for Sleep")
    }
    if store.daemonStatus.enabled && store.daemonStatus.state == .standby {
      return store.t("در انتظار اتصال VPN (آماده خودکار)", "Waiting for VPN (Auto-armed)")
    }
    if store.isArmed {
      return store.effectiveVPN.kind == .none
        ? store.t("در انتظار اتصال VPN (آماده خودکار)", "Waiting for VPN (Auto-armed)")
        : store.t("محافظت‌شده و در حال تفکیک", "Protected & Splitting")
    }
    return store.t("خاموش", "Off")
  }

  private var statusSubtitle: String {
    if !store.daemonReachable {
      return store.t(
        "برای فعال‌سازی تفکیک ترافیک، بسته نصبی کامل را اجرا کنید.",
        "Install the DirectRoute package to enable system-wide splitting.")
    }
    if store.daemonStatus.transitionGraceActive {
      return store.t(
        "تونل قبلی قطع شد؛ در انتظار اتصال VPN جدید با حفظ مسیرهای مستقیم.",
        "Previous tunnel dropped; waiting for VPN reconnect while keeping Direct flows alive.")
    }
    if store.daemonStatus.state == .retrying {
      return store.t(
        "در حال تلاش خودکار برای بازیابی وضعیت شبکه و تونل.",
        "Automatically retrying to restore network and tunnel routing.")
    }
    if store.isArmed {
      if (store.daemonStatus.enabled && store.daemonStatus.state == .standby)
        || store.effectiveVPN.kind == .none
      {
        return store.t(
          "ترافیک عادی شما بدون اختلال است. به‌محض اتصال VPN، تفکیک به‌طور خودکار فعال می‌شود.",
          "Your connection is normal. Splitting activates automatically once your VPN connects.")
      }
      return store.t(
        "مقصدهای مستقیم از اینترنت اصلی و بقیه از VPN عبور می‌کنند.",
        "Selected destinations use local internet; everything else stays in VPN.")
    }
    return store.t(
      "همه ترافیک طبق تنظیمات عادی سیستم و VPN شما عبور می‌کند.",
      "All traffic follows your normal macOS and VPN connection.")
  }

  private func vpnBlockSummary(_ alert: VPNBlockAlert) -> String {
    let target = alert.domain ?? alert.dstIP ?? store.t("سرور VPN", "VPN server")
    let proc = alert.procPath.map { ($0 as NSString).lastPathComponent } ?? store.t("پروسس VPN", "VPN process")
    let reason = alert.reason ?? store.t("اتصال مکرراً مسدود شد", "repeatedly blocked")
    return store.t(
      "\(proc) هنگام اتصال به \(target) متوقف شد (\(reason)).",
      "\(proc) was blocked connecting to \(target) (\(reason))."
    )
  }
}

private struct PopoverNoticeCard: View {
  let color: Color
  let icon: String
  let text: String
  let onDismiss: () -> Void

  var body: some View {
    HStack(alignment: .top, spacing: 7) {
      Image(systemName: icon)
        .font(.system(size: 11))
        .foregroundColor(color)
        .padding(.top, 1)
      Text(text)
        .font(.system(size: 11))
        .foregroundColor(.primary)
        .fixedSize(horizontal: false, vertical: true)
      Spacer(minLength: 4)
      Button(action: onDismiss) {
        Image(systemName: "xmark")
          .font(.system(size: 10))
          .foregroundColor(.secondary)
      }
      .buttonStyle(.plain)
    }
    .padding(9)
    .background(color.opacity(0.1))
    .cornerRadius(8)
  }
}

private struct PopoverStaticNoticeCard: View {
  let color: Color
  let icon: String
  let text: String

  var body: some View {
    HStack(alignment: .top, spacing: 7) {
      Image(systemName: icon)
        .font(.system(size: 11))
        .foregroundColor(color)
        .padding(.top, 1)
      Text(text)
        .font(.system(size: 11))
        .foregroundColor(.primary)
        .fixedSize(horizontal: false, vertical: true)
      Spacer(minLength: 0)
    }
    .padding(9)
    .background(color.opacity(0.12))
    .cornerRadius(8)
  }
}
