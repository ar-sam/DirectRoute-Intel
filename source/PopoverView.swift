import SwiftUI

struct PopoverView: View {
  @ObservedObject var store: Store
  let onOpenMainWindow: () -> Void
  let onQuitApp: () -> Void

  @State private var quickAddExactOnly = false

  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      // Header
      HStack(spacing: 10) {
        ZStack {
          RoundedRectangle(cornerRadius: 8)
            .fill(statusColor.opacity(0.16))
            .frame(width: 32, height: 32)
          Image(systemName: "arrow.triangle.branch")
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

        if store.effectiveVPN.killSwitchActive {
          HStack(spacing: 4) {
            Image(systemName: "shield.fill")
              .font(.system(size: 10))
            Text("Kill-Switch")
              .font(.system(size: 10, weight: .medium))
          }
          .foregroundColor(.orange)
          .padding(.horizontal, 7)
          .padding(.vertical, 5)
          .background(Color.orange.opacity(0.12))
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
            if store.addQuickRule(preserveExact: quickAddExactOnly) {
              quickAddExactOnly = false
            }
          }

          Button {
            if store.addQuickRule(preserveExact: quickAddExactOnly) {
              quickAddExactOnly = false
            }
          } label: {
            Image(systemName: "plus")
              .font(.system(size: 12, weight: .semibold))
          }
          .buttonStyle(.borderedProminent)
          .tint(.teal)
          .disabled(store.quickAddInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }

        Toggle(
          store.t("فقط همین نام دقیق (بدون زیردامنه‌ها)", "Exact host only (no subdomains)"),
          isOn: $quickAddExactOnly
        )
        .toggleStyle(.checkbox)
        .font(.system(size: 11))
        .foregroundColor(.secondary)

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
    .frame(width: 340)
    .environment(\.layoutDirection, store.fa ? .rightToLeft : .leftToRight)
  }

  private var statusColor: Color {
    if !store.daemonReachable { return .secondary }
    switch store.daemonStatus.state {
    case .armed:
      return .teal
    case .reconciling:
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
