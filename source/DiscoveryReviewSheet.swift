import Foundation
import SwiftUI

enum DiscoverySheetMode: Equatable {
  case discover(initialURL: String?, parentRule: RuleDTO?)
  case audit
}

private enum DiscoveryStageTab: Int, CaseIterable, Identifiable {
  case staticScan = 0
  case liveCapture = 1

  var id: Int { rawValue }
}

private struct ReviewCandidateItem: Identifiable, Equatable {
  let id: String  // canonical suggested target
  let classification: DomainClassification
  var selected: Bool
  var useExactOverride: Bool
  let source: String  // "static", "direct", "css", "live"
  let failureCount: Int
  let hasECH: Bool
  let dohSuspected: Bool
  let coveredByBlock: Bool
  let coveredByVPN: Bool

  var effectiveKind: RuleKind {
    if classification.lockExact {
      return useExactOverride ? .domain : .exact
    }
    return classification.suggestedKind
  }

  var effectiveTarget: String {
    if effectiveKind == .exact {
      return classification.host
    }
    return classification.suggestedTarget
  }
}

struct DiscoveryReviewSheet: View {
  @ObservedObject var store: Store
  let mode: DiscoverySheetMode
  @Binding var tempApexActive: Bool
  @Binding var tempApexDomain: String?
  @Environment(\.dismiss) private var dismiss

  // Discover state
  @State private var stageTab: DiscoveryStageTab = .staticScan
  @State private var scanURLInput = ""
  @State private var newRuleAction: RuleAction = .direct
  @State private var newRuleGroup = "General"
  @State private var newRuleDNSMode: DNSMode = .auto
  @State private var isScanning = false
  @State private var scanError: String?
  @State private var scanStatusText: String?
  @State private var wafWarning: String?
  @State private var htmlTruncated = false
  @State private var htmlTruncateLimitKiB = 512
  @State private var highEntropyURLWarning = false
  @State private var sameHostStylesheets: [String] = []
  @State private var showDirectProbeWarning = false
  @State private var directProbeUsed = false
  @State private var candidates: [ReviewCandidateItem] = []
  @State private var pendingDismissedHosts: Set<String> = []
  @State private var excludedExpanded = false
  @State private var activeParentRuleID: String?

  // Live Capture state
  @State private var captureDurationSec = 60
  @State private var captureTempApexDirect = false
  @State private var captureSessionID: String?
  @State private var capturePhase = "idle"
  @State private var captureBaselineRemaining = 0
  @State private var captureRemaining = 0
  @State private var captureECHWarning = false
  @State private var captureDoHWarning = false
  @State private var captureDroppedOverflow = 0
  @State private var captureRevertReason: String?
  @State private var capturePollTask: Task<Void, Never>?
  @State private var stopCaptureTask: Task<Void, Never>?

  // Audit & Batch Scan state
  @State private var auditReport: OfflineAuditReport?
  @State private var batchSelectedRuleIDs: Set<String> = []
  @State private var batchRunning = false
  @State private var batchResults: [BatchScanItemResult] = []
  @State private var batchTask: Task<Void, Never>?
  @State private var batchSelectedNewTargets: [String: Set<String>] = [:]
  @State private var auditSubTab = 0  // 0 = Offline Audit, 1 = Batch Scan

  private var parentRule: RuleDTO? {
    if case .discover(_, let rule) = mode {
      if let id = activeParentRuleID, let live = store.activeProfile.rules.first(where: { $0.id == id }) {
        return live
      }
      return rule
    }
    return nil
  }

  private var effectiveParentHost: String? {
    if let p = parentRule {
      return DomainNormalizer.stripWildcard(p.target)
    }
    let normalized = normalizeScanURL(scanURLInput)
    return URL(string: normalized ?? "")?.host?.lowercased()
  }

  private var recommendedCandidates: [ReviewCandidateItem] {
    candidates.filter { $0.classification.tier == .dedicatedSisterAsset }
  }

  private var needsReviewCandidates: [ReviewCandidateItem] {
    candidates.filter {
      $0.classification.tier == .sharedMultiTenantInfra
        || $0.classification.tier == .paymentGateway
        || $0.classification.tier == .thirdPartyStandard
    }
  }

  private var excludedCandidates: [ReviewCandidateItem] {
    candidates.filter { $0.classification.tier == .excludedKeepOnVPN }
  }

  private var selectedCandidateCount: Int {
    candidates.filter(\.selected).count
  }

  private var needsNewParentCount: Int {
    guard case .discover(_, let p) = mode, p == nil else { return 0 }
    return (effectiveParentHost != nil) ? 1 : 0
  }

  private var totalAddCount: Int {
    selectedCandidateCount + needsNewParentCount
  }

  private var projectedRuleCount: Int {
    store.totalRuleCount + totalAddCount
  }

  private var overBudget: Bool {
    projectedRuleCount > AppConstants.maxRules
  }

  var body: some View {
    VStack(spacing: 0) {
      sheetHeader
      Divider()

      if case .audit = mode {
        auditBody
      } else {
        discoverBody
      }

      Divider()
      sheetFooter
    }
    .frame(minWidth: 740, idealWidth: 800, minHeight: 540, idealHeight: 620)
    .environment(\.layoutDirection, store.fa ? .rightToLeft : .leftToRight)
    .onAppear { setupOnAppear() }
    .onDisappear { cleanupOnDisappear() }
  }

  // MARK: - Header & Footer

  private var sheetHeader: some View {
    HStack(spacing: 12) {
      Image(systemName: mode == .audit ? "checklist" : "sparkles.rectangle.stack")
        .font(.system(size: 20, weight: .semibold))
        .foregroundColor(.teal)

      VStack(alignment: .leading, spacing: 2) {
        Text(
          mode == .audit
            ? store.t("ممیزی و به‌روزرسانی قوانین موجود", "Audit & Upgrade Existing Rules")
            : store.t("کشف و بررسی وابستگی‌ها", "Discover & Review Dependencies")
        )
        .font(.system(size: 16, weight: .bold))

        Text(
          mode == .audit
            ? store.t(
              "بررسی آفلاین بدون اینترنت و اسکن دسته‌ای فقط از مسیر فعلی",
              "Zero-network offline audit and active-route batch scan"
            )
            : store.t(
              "دامنه‌های مرتبط پیش از افزودن با سطح ریسک دسته‌بندی می‌شوند",
              "Discovered dependencies are risk-tiered before anything is added"
            )
        )
        .font(.system(size: 11))
        .foregroundColor(.secondary)
      }

      Spacer()

      // Live Budget Meter
      budgetMeter
    }
    .padding(.horizontal, 18)
    .padding(.vertical, 12)
  }

  private var budgetMeter: some View {
    let added = mode == .audit ? batchSelectedNewCount : totalAddCount
    let projected = store.totalRuleCount + added
    let isOver = projected > AppConstants.maxRules
    let isNear = projected >= Int(Double(AppConstants.maxRules) * 0.9)
    let color: Color = isOver ? .red : (isNear ? .orange : .teal)

    return HStack(spacing: 6) {
      Text("+\(added) • \(projected)/\(AppConstants.maxRules)")
        .font(.system(size: 11, weight: .semibold, design: .monospaced))
        .foregroundColor(color)
        .environment(\.layoutDirection, .leftToRight)
    }
    .padding(.horizontal, 9)
    .padding(.vertical, 4)
    .background(color.opacity(0.12))
    .cornerRadius(6)
  }

  private var batchSelectedNewCount: Int {
    batchSelectedNewTargets.values.reduce(0) { $0 + $1.count }
  }

  private var sheetFooter: some View {
    HStack(spacing: 10) {
      if case .discover = mode, !candidates.isEmpty {
        Button(store.t("انتخاب همه (به‌جز مستثنا)", "Select All (excl. VPN)")) {
          selectAllSafe()
        }
        .buttonStyle(.bordered)

        Button(store.t("لغو انتخاب همه", "Clear Selection")) {
          clearAllSelection()
        }
        .buttonStyle(.bordered)
      }

      Spacer()

      Button(store.t("بستن", "Close")) {
        stopCaptureIfRunning(revert: true)
        cancelBatchScan()
        dismiss()
      }
      .buttonStyle(.bordered)
      .keyboardShortcut(.cancelAction)

      if case .audit = mode {
        if auditSubTab == 1 && batchSelectedNewCount > 0 {
          Button(
            store.t(
              "افزودن \(batchSelectedNewCount) وابستگی انتخاب‌شده",
              "Add \(batchSelectedNewCount) Selected"
            )
          ) {
            applyBatchSelections()
          }
          .buttonStyle(.borderedProminent)
          .tint(.teal)
          .disabled(store.totalRuleCount + batchSelectedNewCount > AppConstants.maxRules)
        }
      } else {
        Button(
          store.t(
            "افزودن انتخاب‌شده‌ها (\(totalAddCount))",
            "Add Selected (\(totalAddCount))"
          )
        ) {
          applyDiscoverSelections()
        }
        .buttonStyle(.borderedProminent)
        .tint(.teal)
        .disabled(overBudget || (selectedCandidateCount == 0 && needsNewParentCount == 0))
      }
    }
    .padding(.horizontal, 18)
    .padding(.vertical, 12)
  }

  // MARK: - Discover Mode Body

  private var discoverBody: some View {
    VStack(alignment: .leading, spacing: 12) {
      // Target URL bar
      VStack(alignment: .leading, spacing: 6) {
        HStack(spacing: 8) {
          TextField(
            store.t("https://example.com  یا  example.com", "https://example.com  or  example.com"),
            text: $scanURLInput
          )
          .textFieldStyle(.roundedBorder)
          .font(.system(size: 12, design: .monospaced))
          .environment(\.layoutDirection, .leftToRight)
          .truncationMode(.head)

          if parentRule == nil {
            Picker("", selection: $newRuleAction) {
              ForEach(RuleAction.allCases, id: \.self) { act in
                Text(L10n.actionLabel(act, fa: store.fa)).tag(act)
              }
            }
            .labelsHidden()
            .frame(width: 105)

            Picker("", selection: $newRuleGroup) {
              ForEach(
                ["General", "Banking", "Government", "Local Services", "Media", "Local Network"],
                id: \.self
              ) { grp in
                Text(L10n.groupLabel(grp, fa: store.fa)).tag(grp)
              }
            }
            .labelsHidden()
            .frame(width: 125)
          }
        }

        if let p = parentRule {
          HStack(spacing: 6) {
            Text(store.t("قانون والد:", "Parent rule:"))
              .font(.system(size: 11))
              .foregroundColor(.secondary)
            Text(p.target)
              .font(.system(size: 11, weight: .semibold, design: .monospaced))
              .environment(\.layoutDirection, .leftToRight)
              .truncationMode(.head)
            if !p.dismissedDependencies.isEmpty {
              Text(
                store.t(
                  "(\(p.dismissedDependencies.count) مورد ردشده قبلی نادیده گرفته می‌شود)",
                  "(\(p.dismissedDependencies.count) previously dismissed hidden)"
                )
              )
              .font(.system(size: 10))
              .foregroundColor(.secondary)

              Button(
                store.t(
                  "بازنشانی ردشده‌ها (\(p.dismissedDependencies.count))",
                  "Reset dismissed (\(p.dismissedDependencies.count))"
                )
              ) {
                resetDismissedDependencies(for: p)
              }
              .buttonStyle(.borderless)
              .font(.system(size: 10, weight: .medium))
              .foregroundColor(.teal)
            }
          }
        }

        if highEntropyURLWarning {
          warningBanner(
            color: .orange,
            icon: "exclamationmark.triangle",
            text: store.t(
              "نشانی شامل بخش پرآنتروپی (توکن/شناسه) است؛ هنگام ذخیره، بخش‌های حساس پاکسازی می‌شوند.",
              "URL contains a high-entropy token segment; sensitive parts are stripped when saved."
            )
          )
        }
      }

      // Stage Switcher
      Picker("", selection: $stageTab) {
        Text(store.t("مرحله ۱: اسکن استاتیک", "Stage 1: Static Pre-Scan"))
          .tag(DiscoveryStageTab.staticScan)
        Text(store.t("مرحله ۲: پایش زنده", "Stage 2: Live Capture"))
          .tag(DiscoveryStageTab.liveCapture)
      }
      .pickerStyle(.segmented)
      .frame(maxWidth: 420)

      if stageTab == .staticScan {
        staticScanControls
      } else {
        liveCaptureControls
      }

      if let wafWarning {
        warningBanner(
          color: .orange,
          icon: "shield.lefthalf.filled",
          text: store.t(
            "احتمال چالش WAF (\(wafWarning)). می‌توانید از «پایش زنده» یا «بررسی مستقیم» استفاده کنید.",
            "WAF challenge suspected (\(wafWarning)). Try Live Capture or Probe via Direct connection."
          )
        )
      }

      if htmlTruncated {
        warningBanner(
          color: .blue,
          icon: "doc.text",
          text: store.t(
            "پاسخ HTML بیش از \(htmlTruncateLimitKiB) کیلوبایت بود و برش داده شد.",
            "HTML response exceeded \(htmlTruncateLimitKiB) KiB and was truncated."
          )
        )
      }

      if let scanError {
        warningBanner(color: .red, icon: "xmark.octagon", text: scanError)
      } else if let scanStatusText {
        Text(scanStatusText)
          .font(.system(size: 11))
          .foregroundColor(.secondary)
      }

      // Tiered Candidates List
      candidatesListView
    }
    .padding(.horizontal, 18)
    .padding(.vertical, 12)
  }

  private var staticScanControls: some View {
    VStack(alignment: .leading, spacing: 8) {
      HStack(spacing: 8) {
        Button {
          Task { await runStaticScanActiveRoute() }
        } label: {
          HStack(spacing: 6) {
            if isScanning {
              ProgressView().scaleEffect(0.65)
            } else {
              Image(systemName: "magnifyingglass")
            }
            Text(store.t("اسکن (مسیر فعلی)", "Scan (Active Route)"))
          }
        }
        .buttonStyle(.borderedProminent)
        .tint(.teal)
        .disabled(isScanning || scanURLInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

        Button {
          showDirectProbeWarning.toggle()
        } label: {
          HStack(spacing: 6) {
            Image(systemName: "network")
            Text(store.t("بررسی از مسیر مستقیم", "Probe via Direct connection"))
          }
        }
        .buttonStyle(.bordered)
        .disabled(isScanning || scanURLInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

        if !sameHostStylesheets.isEmpty {
          Button {
            Task { await runDirectCSSProbe() }
          } label: {
            HStack(spacing: 5) {
              Image(systemName: "paintbrush")
              Text(
                store.t(
                  "اسکن CSS هم‌دامنه (\(sameHostStylesheets.count))",
                  "Probe Same-Host CSS (\(sameHostStylesheets.count))"
                )
              )
            }
          }
          .buttonStyle(.bordered)
          .disabled(isScanning || !store.daemonReachable)
        }

        Spacer()
      }

      if showDirectProbeWarning {
        VStack(alignment: .leading, spacing: 8) {
          HStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
              .foregroundColor(.orange)
            Text(
              store.t(
                "هشدار نشت ISP: این درخواست از مسیر مستقیم (خارج از VPN) ارسال می‌شود و ISP شما نام دامنه و IP مقصد را می‌بیند.",
                "ISP Leak Warning: This request leaves over your direct connection (outside VPN). Your ISP will see the target domain and IP."
              )
            )
            .font(.system(size: 11))
            .fixedSize(horizontal: false, vertical: true)
          }

          HStack(spacing: 8) {
            Button(store.t("ادامه از مسیر مستقیم", "Proceed via Direct")) {
              showDirectProbeWarning = false
              Task { await runDirectProbe() }
            }
            .buttonStyle(.borderedProminent)
            .tint(.orange)
            .disabled(!store.daemonReachable)

            Button(store.t("انصراف", "Cancel")) {
              showDirectProbeWarning = false
            }
            .buttonStyle(.bordered)

            if !store.daemonReachable {
              Text(
                store.t(
                  "سرویس پس‌زمینه متصل نیست.",
                  "Background daemon is not connected."
                )
              )
              .font(.system(size: 10))
              .foregroundColor(.red)
            }
          }
        }
        .padding(10)
        .background(Color.orange.opacity(0.1))
        .cornerRadius(8)
      }
    }
  }

  private var liveCaptureControls: some View {
    VStack(alignment: .leading, spacing: 8) {
      HStack(spacing: 12) {
        Picker(store.t("مدت:", "Duration:"), selection: $captureDurationSec) {
          Text(store.t("۳۰ ثانیه", "30s")).tag(30)
          Text(store.t("۶۰ ثانیه", "60s")).tag(60)
          Text(store.t("۹۰ ثانیه", "90s")).tag(90)
          Text(store.t("۱۲۰ ثانیه", "120s")).tag(120)
        }
        .frame(width: 150)
        .disabled(captureSessionID != nil)

        Toggle(
          store.t(
            "مسیر موقت مستقیم برای دامنه اصلی (قابل بازگشت)",
            "Temporary direct apex during capture (auto-reverts)"
          ),
          isOn: $captureTempApexDirect
        )
        .toggleStyle(.checkbox)
        .font(.system(size: 11))
        .disabled(captureSessionID != nil)

        Spacer()

        if captureSessionID == nil {
          Button {
            Task { await startLiveCapture() }
          } label: {
            HStack(spacing: 6) {
              Image(systemName: "record.circle")
              Text(store.t("شروع پایش زنده", "Start Live Capture"))
            }
          }
          .buttonStyle(.borderedProminent)
          .tint(.teal)
          .disabled(!store.daemonReachable || effectiveParentHost == nil)
        } else {
          Button {
            stopCaptureIfRunning(revert: true)
          } label: {
            HStack(spacing: 6) {
              Image(systemName: "stop.circle.fill")
              Text(store.t("توقف و بازگشت", "Stop & Revert"))
            }
          }
          .buttonStyle(.borderedProminent)
          .tint(.red)
        }
      }

      if captureSessionID != nil {
        HStack(spacing: 10) {
          ProgressView().scaleEffect(0.65)
          if capturePhase == "baseline" {
            Text(
              store.t(
                "در حال ثبت خط مبنا… \(captureBaselineRemaining) ثانیه باقی مانده",
                "Recording baseline… \(captureBaselineRemaining)s remaining"
              )
            )
            .font(.system(size: 11, weight: .medium))
          } else {
            Text(
              store.t(
                "پایش فعال… \(captureRemaining) ثانیه باقی مانده — اکنون سایت را در مرورگر باز کنید",
                "Capturing… \(captureRemaining)s remaining — browse the target site now"
              )
            )
            .font(.system(size: 11, weight: .medium))
          }
          Spacer()
          if captureDroppedOverflow > 0 {
            Text(
              store.t(
                "حذف سرریز: \(captureDroppedOverflow)",
                "Dropped overflow: \(captureDroppedOverflow)"
              )
            )
            .font(.system(size: 10, design: .monospaced))
            .foregroundColor(.orange)
          }
        }
        .padding(8)
        .background(Color.teal.opacity(0.08))
        .cornerRadius(7)
      } else if captureDroppedOverflow > 0 {
        Text(
          store.t(
            "تعداد \(captureDroppedOverflow) مشاهده به‌دلیل سرریز بافر حذف شد.",
            "\(captureDroppedOverflow) observations were dropped due to buffer overflow."
          )
        )
        .font(.system(size: 11))
        .foregroundColor(.orange)
      }

      if captureECHWarning {
        warningBanner(
          color: .orange,
          icon: "lock.shield",
          text: store.t(
            "هشدار ECH: برخی اتصالات از Encrypted ClientHello استفاده می‌کنند و ممکن است نام واقعی دامنه در SNI دیده نشود.",
            "ECH Warning: Encrypted ClientHello detected; some hostnames may be hidden from SNI inspection."
          )
        )
      }

      if captureDoHWarning {
        warningBanner(
          color: .orange,
          icon: "network.badge.shield.half.filled",
          text: store.t(
            "هشدار DoH: ترافیک DNS رمزنگاری‌شده مشاهده شد؛ ممکن است برخی دامنه‌ها ثبت نشوند.",
            "DoH Warning: DNS-over-HTTPS activity suspected; some domains may not be observed."
          )
        )
      }

      if let captureRevertReason, !captureRevertReason.isEmpty {
        warningBanner(
          color: .blue,
          icon: "arrow.uturn.backward.circle",
          text: store.t(
            "قانون موقت دامنه اصلی بازگردانده شد: \(captureRevertReason)",
            "Temporary apex direct rule reverted: \(captureRevertReason)"
          )
        )
      }

      if !store.daemonReachable {
        warningBanner(
          color: .red,
          icon: "wifi.slash",
          text: store.t(
            "برای پایش زنده، سرویس پس‌زمینه DirectRoute باید متصل باشد.",
            "The DirectRoute background daemon must be connected for live capture."
          )
        )
      }
    }
  }

  private var candidatesListView: some View {
    Group {
      if candidates.isEmpty {
        VStack(spacing: 8) {
          Image(systemName: "sparkle.magnifyingglass")
            .font(.system(size: 28))
            .foregroundColor(.secondary)
          Text(
            store.t(
              "هنوز دامنه‌ای کشف نشده است",
              "No dependencies discovered yet"
            )
          )
          .font(.system(size: 13, weight: .medium))
          Text(
            store.t(
              "نشانی سایت را وارد کرده و اسکن استاتیک یا پایش زنده را اجرا کنید.",
              "Enter a target URL and run Static Pre-Scan or Live Capture."
            )
          )
          .font(.system(size: 11))
          .foregroundColor(.secondary)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
      } else {
        ScrollView {
          VStack(alignment: .leading, spacing: 10) {
            if !recommendedCandidates.isEmpty {
              candidateSectionHeader(
                title: L10n.riskTierLabel(.dedicatedSisterAsset, fa: store.fa),
                count: recommendedCandidates.count,
                color: .green
              )
              ForEach(recommendedCandidates) { item in
                candidateRow(item)
              }
            }

            if !needsReviewCandidates.isEmpty {
              candidateSectionHeader(
                title: store.t(
                  "نیازمند بررسی (پیش‌فرض انتخاب‌نشده)",
                  "Needs Review (Unchecked by Default)"
                ),
                count: needsReviewCandidates.count,
                color: .orange
              )
              ForEach(needsReviewCandidates) { item in
                candidateRow(item)
              }
            }

            if !excludedCandidates.isEmpty {
              DisclosureGroup(isExpanded: $excludedExpanded) {
                VStack(spacing: 4) {
                  ForEach(excludedCandidates) { item in
                    candidateRow(item)
                  }
                }
                .padding(.top, 4)
              } label: {
                HStack(spacing: 6) {
                  Text(L10n.riskTierLabel(.excludedKeepOnVPN, fa: store.fa))
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(.secondary)
                  Text("(\(excludedCandidates.count))")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(.secondary)
                  Spacer()
                  Text(
                    store.t(
                      "خارج از «انتخاب همه»",
                      "Excluded from Select All"
                    )
                  )
                  .font(.system(size: 10))
                  .foregroundColor(.secondary)
                }
              }
              .padding(8)
              .background(Color.secondary.opacity(0.06))
              .cornerRadius(8)
            }
          }
          .padding(.vertical, 2)
        }
      }
    }
  }

  private func candidateSectionHeader(title: String, count: Int, color: Color) -> some View {
    HStack(spacing: 6) {
      Circle().fill(color).frame(width: 7, height: 7)
      Text(title)
        .font(.system(size: 12, weight: .semibold))
      Text("(\(count))")
        .font(.system(size: 11, design: .monospaced))
        .foregroundColor(.secondary)
      Spacer()
    }
    .padding(.top, 4)
  }

  private func candidateRow(_ item: ReviewCandidateItem) -> some View {
    HStack(spacing: 8) {
      Toggle(
        "",
        isOn: Binding(
          get: { item.selected },
          set: { newVal in
            if let idx = candidates.firstIndex(where: { $0.id == item.id }) {
              candidates[idx].selected = newVal
            }
          }
        )
      )
      .labelsHidden()
      .toggleStyle(.checkbox)

      VStack(alignment: .leading, spacing: 2) {
        HStack(spacing: 6) {
          Text(item.effectiveTarget)
            .font(.system(size: 12, weight: .medium, design: .monospaced))
            .lineLimit(1)
            .truncationMode(.head)
            .environment(\.layoutDirection, .leftToRight)

          Text(L10n.kindLabel(item.effectiveKind, fa: store.fa))
            .font(.system(size: 9, weight: .medium))
            .padding(.horizontal, 5)
            .padding(.vertical, 1)
            .background(Color.teal.opacity(0.12))
            .foregroundColor(.teal)
            .cornerRadius(4)

          Text(L10n.riskBadgeLabel(item.classification.tier, fa: store.fa))
            .font(.system(size: 9, weight: .medium))
            .padding(.horizontal, 5)
            .padding(.vertical, 1)
            .background(tierColor(item.classification.tier).opacity(0.13))
            .foregroundColor(tierColor(item.classification.tier))
            .cornerRadius(4)

          if item.coveredByBlock {
            Text(store.t("تعارض: Block", "Conflict: Block"))
              .font(.system(size: 9, weight: .semibold))
              .padding(.horizontal, 5)
              .padding(.vertical, 1)
              .background(Color.red.opacity(0.14))
              .foregroundColor(.red)
              .cornerRadius(4)
          } else if item.coveredByVPN {
            Text(store.t("پوشش: VPN", "Covered: VPN"))
              .font(.system(size: 9, weight: .semibold))
              .padding(.horizontal, 5)
              .padding(.vertical, 1)
              .background(Color.purple.opacity(0.14))
              .foregroundColor(.purple)
              .cornerRadius(4)
          }

          if item.hasECH {
            Text("ECH")
              .font(.system(size: 9, weight: .semibold))
              .padding(.horizontal, 4)
              .padding(.vertical, 1)
              .background(Color.orange.opacity(0.14))
              .foregroundColor(.orange)
              .cornerRadius(4)
          }
          if item.dohSuspected {
            Text("DoH")
              .font(.system(size: 9, weight: .semibold))
              .padding(.horizontal, 4)
              .padding(.vertical, 1)
              .background(Color.orange.opacity(0.14))
              .foregroundColor(.orange)
              .cornerRadius(4)
          }
        }

        HStack(spacing: 8) {
          Text(L10n.discoveryReasonLabel(item.classification.reasonKey, fa: store.fa))
            .font(.system(size: 10))
            .foregroundColor(.secondary)

          if item.effectiveTarget != item.classification.host {
            Text(item.classification.host)
              .font(.system(size: 9, design: .monospaced))
              .foregroundColor(.secondary)
              .lineLimit(1)
              .truncationMode(.head)
              .environment(\.layoutDirection, .leftToRight)
          }

          if item.failureCount > 0 {
            Text(
              store.t(
                "خطا در اتصال: \(item.failureCount)",
                "Failures: \(item.failureCount)"
              )
            )
            .font(.system(size: 10))
            .foregroundColor(.red)
          }
        }
      }

      Spacer()

      if item.classification.lockExact && item.classification.tier == .sharedMultiTenantInfra {
        Toggle(
          store.t("نادیده‌گرفتن قفل دقیق", "Allow .domain"),
          isOn: Binding(
            get: { item.useExactOverride },
            set: { newVal in
              if let idx = candidates.firstIndex(where: { $0.id == item.id }) {
                candidates[idx].useExactOverride = newVal
              }
            }
          )
        )
        .toggleStyle(.checkbox)
        .font(.system(size: 10))
        .foregroundColor(.secondary)
      }

      Button {
        dismissCandidate(item)
      } label: {
        Image(systemName: "eye.slash")
          .font(.system(size: 11))
          .foregroundColor(.secondary)
      }
      .buttonStyle(.borderless)
      .help(store.t("نادیده گرفتن این وابستگی در اسکن‌های بعدی", "Dismiss this dependency in future scans"))
    }
    .padding(.horizontal, 10)
    .padding(.vertical, 6)
    .background(Color.secondary.opacity(0.05))
    .cornerRadius(7)
  }

  // MARK: - Audit & Batch Scan Body

  private var auditBody: some View {
    VStack(alignment: .leading, spacing: 12) {
      Picker("", selection: $auditSubTab) {
        Text(
          store.t(
            "ممیزی آفلاین (\(auditReport?.findings.count ?? 0))",
            "Offline Audit (\(auditReport?.findings.count ?? 0))"
          )
        )
        .tag(0)
        Text(store.t("اسکن دسته‌ای (مقایسه سه‌طرفه)", "Batch Scan (3-Way Diff)"))
          .tag(1)
      }
      .pickerStyle(.segmented)
      .frame(maxWidth: 460)

      if auditSubTab == 0 {
        offlineAuditView
      } else {
        batchScanView
      }
    }
    .padding(.horizontal, 18)
    .padding(.vertical, 12)
  }

  private var offlineAuditView: some View {
    let report = auditReport ?? OfflineRuleAuditor.audit(store.activeProfile.rules)
    return VStack(alignment: .leading, spacing: 10) {
      HStack {
        Text(
          store.t(
            "بررسی آفلاین \(report.scannedRuleCount) قانون انجام شد (بدون هیچ ارتباط شبکه‌ای).",
            "Audited \(report.scannedRuleCount) rules offline (zero network traffic)."
          )
        )
        .font(.system(size: 12))
        .foregroundColor(.secondary)
        Spacer()
        Button(store.t("بررسی مجدد", "Re-run Audit")) {
          auditReport = OfflineRuleAuditor.audit(store.activeProfile.rules)
        }
        .buttonStyle(.bordered)
      }

      if report.findings.isEmpty {
        VStack(spacing: 8) {
          Image(systemName: "checkmark.seal.fill")
            .font(.system(size: 28))
            .foregroundColor(.green)
          Text(store.t("هیچ مشکلی در ممیزی آفلاین یافت نشد.", "No offline audit issues found."))
            .font(.system(size: 13, weight: .medium))
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
      } else {
        ScrollView {
          VStack(spacing: 6) {
            ForEach(report.findings) { finding in
              auditFindingRow(finding)
            }
          }
        }
      }
    }
  }

  private func auditFindingRow(_ finding: AuditFinding) -> some View {
    HStack(spacing: 10) {
      Image(systemName: auditIcon(finding.kind))
        .foregroundColor(auditColor(finding.kind))
        .font(.system(size: 14))

      VStack(alignment: .leading, spacing: 2) {
        HStack(spacing: 6) {
          Text(L10n.auditFindingLabel(finding.kind, fa: store.fa))
            .font(.system(size: 11, weight: .semibold))
          Text(finding.target)
            .font(.system(size: 11, design: .monospaced))
            .lineLimit(1)
            .truncationMode(.head)
            .environment(\.layoutDirection, .leftToRight)
          if let related = finding.relatedTarget {
            Text("↔")
              .font(.system(size: 10))
              .foregroundColor(.secondary)
            Text(related)
              .font(.system(size: 11, design: .monospaced))
              .lineLimit(1)
              .truncationMode(.head)
              .environment(\.layoutDirection, .leftToRight)
          }
        }
        Text(L10n.discoveryReasonLabel(finding.messageKey, fa: store.fa))
          .font(.system(size: 10))
          .foregroundColor(.secondary)
      }

      Spacer()

      switch finding.kind {
      case .redundantSubdomain:
        Button(store.t("غیرفعال کردن", "Disable")) {
          if var r = store.activeProfile.rules.first(where: { $0.id == finding.ruleID }) {
            r.enabled = false
            store.updateRule(r)
            auditReport = OfflineRuleAuditor.audit(store.activeProfile.rules)
          }
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
      case .riskySharedInfraOrTracker:
        Button(store.t("تبدیل به دقیق", "Switch to Exact")) {
          if var r = store.activeProfile.rules.first(where: { $0.id == finding.ruleID }) {
            r.kind = .exact
            store.updateRule(r)
            auditReport = OfflineRuleAuditor.audit(store.activeProfile.rules)
          }
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
      case .legacyUnlinkedSibling:
        if let relatedID = finding.relatedRuleID,
          let parentUUID = UUID(uuidString: finding.ruleID)
        {
          Button(store.t("پیوند دادن", "Link")) {
            if var child = store.activeProfile.rules.first(where: { $0.id == relatedID }) {
              if !child.parentRuleIDs.contains(parentUUID) {
                child.parentRuleIDs.append(parentUUID)
              }
              child.origin = .discoveredAuto
              store.updateRule(child)
              auditReport = OfflineRuleAuditor.audit(store.activeProfile.rules)
            }
          }
          .buttonStyle(.bordered)
          .controlSize(.small)
        }
      case .precedenceConflict:
        EmptyView()
      }
    }
    .padding(.horizontal, 10)
    .padding(.vertical, 7)
    .background(Color.secondary.opacity(0.06))
    .cornerRadius(7)
  }

  private var batchScanView: some View {
    let scannable = store.activeProfile.rules.filter { $0.kind == .domain || $0.kind == .exact }
    return VStack(alignment: .leading, spacing: 10) {
      HStack(spacing: 8) {
        Text(
          store.t(
            "حداکثر \(BatchScanner.maxBatchSize) قانون — فقط مسیر فعلی (بدون بررسی مستقیم). وابستگی‌های دیده‌نشده حذف نمی‌شوند.",
            "Up to \(BatchScanner.maxBatchSize) rules — active route only (no direct probe). Unseen dependencies are never auto-deleted."
          )
        )
        .font(.system(size: 11))
        .foregroundColor(.secondary)

        Spacer()

        if batchRunning {
          Button(store.t("توقف اسکن", "Cancel Scan")) {
            cancelBatchScan()
          }
          .buttonStyle(.bordered)
          .tint(.red)
        } else {
          Button(store.t("شروع اسکن دسته‌ای", "Run Batch Scan")) {
            startBatchScan(scannable)
          }
          .buttonStyle(.borderedProminent)
          .tint(.teal)
          .disabled(batchSelectedRuleIDs.isEmpty)
        }
      }

      if batchResults.isEmpty {
        HStack(spacing: 8) {
          Button(store.t("انتخاب همه (تا ۵۰)", "Select All (max 50)")) {
            batchSelectedRuleIDs = Set(scannable.prefix(BatchScanner.maxBatchSize).map(\.id))
          }
          .buttonStyle(.bordered)
          .controlSize(.small)

          Button(store.t("پاک کردن انتخاب", "Clear")) {
            batchSelectedRuleIDs.removeAll()
          }
          .buttonStyle(.bordered)
          .controlSize(.small)
          Spacer()
        }

        ScrollView {
          VStack(spacing: 4) {
            ForEach(scannable) { rule in
              HStack(spacing: 8) {
                Toggle(
                  "",
                  isOn: Binding(
                    get: { batchSelectedRuleIDs.contains(rule.id) },
                    set: { checked in
                      if checked && batchSelectedRuleIDs.count < BatchScanner.maxBatchSize {
                        batchSelectedRuleIDs.insert(rule.id)
                      } else {
                        batchSelectedRuleIDs.remove(rule.id)
                      }
                    }
                  )
                )
                .labelsHidden()
                .toggleStyle(.checkbox)

                Text(rule.target)
                  .font(.system(size: 12, design: .monospaced))
                  .lineLimit(1)
                  .truncationMode(.head)
                  .environment(\.layoutDirection, .leftToRight)

                Spacer()

                if let src = rule.sourceURL {
                  Text(src)
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(.secondary)
                    .lineLimit(1)
                    .truncationMode(.head)
                    .frame(maxWidth: 240, alignment: .trailing)
                    .environment(\.layoutDirection, .leftToRight)
                }
              }
              .padding(.horizontal, 8)
              .padding(.vertical, 5)
              .background(Color.secondary.opacity(0.05))
              .cornerRadius(6)
            }
          }
        }
      } else {
        ScrollView {
          VStack(spacing: 8) {
            ForEach(Array(batchResults.enumerated()), id: \.offset) { _, res in
              batchDiffCard(res)
            }
          }
        }
      }
    }
  }

  private func batchDiffCard(_ res: BatchScanItemResult) -> some View {
    VStack(alignment: .leading, spacing: 6) {
      HStack {
        Text(res.target)
          .font(.system(size: 12, weight: .semibold, design: .monospaced))
          .environment(\.layoutDirection, .leftToRight)
          .truncationMode(.head)
        Spacer()
        if let err = res.errorMessage {
          Text(err)
            .font(.system(size: 10))
            .foregroundColor(.red)
        } else if res.wafSuspected {
          Text(store.t("احتمال WAF", "WAF Suspected"))
            .font(.system(size: 10, weight: .medium))
            .foregroundColor(.orange)
        }
      }

      if let diff = res.diff {
        if !diff.newCandidates.isEmpty {
          VStack(alignment: .leading, spacing: 3) {
            Text(
              store.t(
                "جدید (\(diff.newCandidates.count))",
                "New (\(diff.newCandidates.count))"
              )
            )
            .font(.system(size: 10, weight: .semibold))
            .foregroundColor(.teal)

            ForEach(diff.newCandidates, id: \.suggestedTarget) { cls in
              let isChecked = batchSelectedNewTargets[res.ruleID]?.contains(cls.suggestedTarget) ?? false
              HStack(spacing: 6) {
                Toggle(
                  "",
                  isOn: Binding(
                    get: { isChecked },
                    set: { checked in
                      var set = batchSelectedNewTargets[res.ruleID] ?? []
                      if checked {
                        set.insert(cls.suggestedTarget)
                      } else {
                        set.remove(cls.suggestedTarget)
                      }
                      batchSelectedNewTargets[res.ruleID] = set
                    }
                  )
                )
                .labelsHidden()
                .toggleStyle(.checkbox)

                Text(cls.suggestedTarget)
                  .font(.system(size: 11, design: .monospaced))
                  .environment(\.layoutDirection, .leftToRight)
                  .truncationMode(.head)

                Text(L10n.riskBadgeLabel(cls.tier, fa: store.fa))
                  .font(.system(size: 9))
                  .foregroundColor(tierColor(cls.tier))
              }
            }
          }
        }

        if !diff.existingMatched.isEmpty {
          Text(
            store.t(
              "تأییدشده قبلی: \(diff.existingMatched.count)",
              "Existing matched: \(diff.existingMatched.count)"
            )
          )
          .font(.system(size: 10))
          .foregroundColor(.green)
        }

        if !diff.unseenKept.isEmpty {
          Text(
            store.t(
              "دیده‌نشده (نگهداری‌شده): \(diff.unseenKept.joined(separator: ", "))",
              "Unseen (kept): \(diff.unseenKept.joined(separator: ", "))"
            )
          )
          .font(.system(size: 10))
          .foregroundColor(.secondary)
          .environment(\.layoutDirection, .leftToRight)
          .truncationMode(.head)
        }
      }
    }
    .padding(10)
    .background(Color.secondary.opacity(0.06))
    .cornerRadius(8)
  }

  // MARK: - Actions & Logic

  private func setupOnAppear() {
    switch mode {
    case .discover(let initialURL, let parent):
      activeParentRuleID = parent?.id
      if let p = parent {
        scanURLInput = p.sourceURL ?? "https://\(DomainNormalizer.stripWildcard(p.target))/"
        newRuleAction = p.action
        newRuleGroup = p.group
        newRuleDNSMode = p.dnsMode
      } else if let raw = initialURL, !raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        scanURLInput = trimmed.hasPrefix("http://") || trimmed.hasPrefix("https://")
          ? trimmed : "https://\(trimmed)/"
      }
      if let san = URLSanitizer.sanitize(scanURLInput) {
        highEntropyURLWarning = san.hasHighEntropyToken
      }
    case .audit:
      auditReport = OfflineRuleAuditor.audit(store.activeProfile.rules)
    }
  }

  private func cleanupOnDisappear() {
    stopCaptureIfRunning(revert: true)
    cancelBatchScan()
  }

  private func normalizeScanURL(_ raw: String) -> String? {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return nil }
    let withScheme = trimmed.hasPrefix("http://") || trimmed.hasPrefix("https://")
      ? trimmed : "https://\(trimmed)/"
    return URLSanitizer.sanitize(withScheme)?.sanitized ?? withScheme
  }

  private func runStaticScanActiveRoute() async {
    guard let urlString = normalizeScanURL(scanURLInput) else {
      scanError = store.t("نشانی واردشده معتبر نیست.", "Invalid URL.")
      return
    }
    highEntropyURLWarning = URLSanitizer.sanitize(urlString)?.hasHighEntropyToken ?? false
    isScanning = true
    scanError = nil
    wafWarning = nil
    htmlTruncated = false
    directProbeUsed = false
    scanStatusText = store.t("در حال اسکن از مسیر فعلی…", "Scanning via active route…")
    defer { isScanning = false }

    do {
      let result = try await StaticScanner.scanActiveRoute(url: urlString, parentHost: effectiveParentHost)
      wafWarning = result.wafSuspected ? (result.wafReason ?? "WAF") : nil
      htmlTruncateLimitKiB = 512
      htmlTruncated = result.htmlTruncated
      sameHostStylesheets = result.sameHostStylesheetURLs
      mergeClassifications(result.classifications, source: "static")
      scanStatusText = store.t(
        "اسکن تمام شد: \(result.extractedHosts.count) دامنه پیدا شد.",
        "Scan complete: \(result.extractedHosts.count) hosts found."
      )
    } catch {
      scanError = store.t(
        "خطا در اسکن استاتیک: \(error.localizedDescription)",
        "Static scan failed: \(error.localizedDescription)"
      )
      scanStatusText = nil
    }
  }

  private func runDirectProbe() async {
    guard let urlString = normalizeScanURL(scanURLInput) else {
      scanError = store.t("نشانی واردشده معتبر نیست.", "Invalid URL.")
      return
    }
    isScanning = true
    scanError = nil
    wafWarning = nil
    directProbeUsed = true
    scanStatusText = store.t("در حال بررسی از مسیر مستقیم…", "Probing via direct connection…")
    defer { isScanning = false }

    do {
      let probe = try await store.daemonClient.probeDirectURL(url: urlString)
      let parsed = StaticScanner.parseHTML(
        html: probe.html,
        finalURL: probe.finalURL.isEmpty ? urlString : probe.finalURL,
        statusCode: probe.statusCode,
        contentType: probe.contentType,
        htmlTruncated: probe.htmlTruncated,
        parentHost: effectiveParentHost
      )
      wafWarning = (probe.wafSuspected || parsed.wafSuspected) ? (parsed.wafReason ?? "WAF") : nil
      htmlTruncateLimitKiB = 384
      htmlTruncated = probe.htmlTruncated
      sameHostStylesheets = parsed.sameHostStylesheetURLs
      mergeClassifications(parsed.classifications, source: "direct")
      scanStatusText = store.t(
        "بررسی مستقیم انجام شد (IP: \(probe.resolvedIP)) — \(parsed.extractedHosts.count) دامنه پیدا شد.",
        "Direct probe complete (IP: \(probe.resolvedIP)) — \(parsed.extractedHosts.count) hosts found."
      )
    } catch let err as DaemonError {
      scanError = err.localizedMessage(fa: store.fa)
      scanStatusText = nil
    } catch {
      scanError = error.localizedDescription
      scanStatusText = nil
    }
  }

  private func runDirectCSSProbe() async {
    guard let host = effectiveParentHost, !sameHostStylesheets.isEmpty else { return }
    isScanning = true
    scanError = nil
    scanStatusText = store.t("در حال اسکن فایل‌های CSS…", "Probing same-host CSS…")
    defer { isScanning = false }

    do {
      let cssRes = try await store.daemonClient.probeDirectSameHostCSS(
        host: host,
        urls: Array(sameHostStylesheets.prefix(5))
      )
      var foundHosts = Set<String>()
      for sheet in cssRes.stylesheets {
        for rawURL in StaticScanner.extractCSSURLs(from: sheet.content) {
          if let resolved = URL(string: rawURL, relativeTo: URL(string: sheet.url))?.absoluteURL,
            let h = resolved.host?.lowercased()
          {
            foundHosts.insert(h)
          }
        }
      }
      let cls = foundHosts.sorted().map { DomainClassifier.classify($0, parentHost: host) }
      mergeClassifications(cls, source: "css")
      scanStatusText = store.t(
        "اسکن CSS تمام شد: \(foundHosts.count) دامنه جدید.",
        "CSS probe complete: \(foundHosts.count) hosts extracted."
      )
    } catch let err as DaemonError {
      scanError = err.localizedMessage(fa: store.fa)
      scanStatusText = nil
    } catch {
      scanError = error.localizedDescription
      scanStatusText = nil
    }
  }

  private func startLiveCapture() async {
    guard let host = effectiveParentHost else { return }
    // Ensure any previous stop_capture completes before starting a new session so it cannot cancel the new one.
    if let prevStop = stopCaptureTask {
      await prevStop.value
      stopCaptureTask = nil
    }
    scanError = nil
    captureRevertReason = nil
    captureECHWarning = false
    captureDoHWarning = false
    captureDroppedOverflow = 0

    do {
      let res = try await store.daemonClient.startCapture(
        targetHost: host,
        durationSec: captureDurationSec,
        baselineSec: 6,
        tempApexDirect: captureTempApexDirect
      )
      captureSessionID = res.sessionID
      capturePhase = res.phase
      tempApexActive = res.tempApexActive
      tempApexDomain = res.tempApexDomain

      capturePollTask?.cancel()
      let sid = res.sessionID
      capturePollTask = Task {
        var consecutiveFailures = 0
        let maxConsecutiveFailures = 3
        while !Task.isCancelled {
          try? await Task.sleep(nanoseconds: 1_000_000_000)
          if Task.isCancelled { break }
          do {
            let poll = try await store.daemonClient.pollCapture(sessionID: sid)
            consecutiveFailures = 0
            await MainActor.run {
              guard self.captureSessionID == sid else { return }
              self.capturePhase = poll.phase
              self.captureBaselineRemaining = poll.baselineRemainingSec
              self.captureRemaining = poll.captureRemainingSec
              self.captureECHWarning = poll.echWarning
              self.captureDoHWarning = poll.dohWarning
              self.captureDroppedOverflow = poll.droppedOverflowCount
              self.tempApexActive = poll.tempApexActive
              if let reason = poll.tempApexRevertReason {
                self.captureRevertReason = reason
              }
              self.mergeObservations(poll.observations)
              if poll.phase == "stopped" || poll.phase == "idle" {
                self.captureSessionID = nil
                self.tempApexActive = false
                self.tempApexDomain = nil
                self.capturePollTask?.cancel()
              }
            }
          } catch {
            if Task.isCancelled { break }
            consecutiveFailures += 1
            if consecutiveFailures >= maxConsecutiveFailures {
              let errText = (error as? DaemonError)?.localizedMessage(fa: store.fa) ?? error.localizedDescription
              await MainActor.run {
                guard self.captureSessionID == sid else { return }
                self.captureSessionID = nil
                self.capturePhase = "idle"
                self.tempApexActive = false
                self.tempApexDomain = nil
                self.scanError = self.store.t(
                  "ارتباط پایش زنده پس از \(maxConsecutiveFailures) تلاش قطع شد: \(errText)",
                  "Live capture stopped after \(maxConsecutiveFailures) consecutive poll errors: \(errText)"
                )
              }
              break
            }
          }
        }
      }
    } catch let err as DaemonError {
      scanError = err.localizedMessage(fa: store.fa)
    } catch {
      scanError = error.localizedDescription
    }
  }

  private func stopCaptureIfRunning(revert: Bool) {
    capturePollTask?.cancel()
    capturePollTask = nil
    guard let sid = captureSessionID else {
      if revert {
        tempApexActive = false
        tempApexDomain = nil
      }
      return
    }
    captureSessionID = nil
    capturePhase = "stopped"
    tempApexActive = false
    tempApexDomain = nil
    let client = store.daemonClient
    let prevStop = stopCaptureTask
    stopCaptureTask = Task {
      if let prevStop {
        await prevStop.value
      }
      _ = try? await client.stopCapture(sessionID: sid)
    }
  }

  private func mergeObservations(_ observations: [CaptureObservation]) {
    let parentHost = effectiveParentHost
    var clsList: [DomainClassification] = []
    var obsByHost: [String: CaptureObservation] = [:]
    for obs in observations {
      let bare = DomainNormalizer.stripWildcard(obs.domain)
      guard !bare.isEmpty else { continue }
      obsByHost[bare] = obs
      clsList.append(DomainClassifier.classify(bare, parentHost: parentHost))
    }
    mergeClassifications(clsList, source: "live", obsMap: obsByHost)
  }

  private func mergeClassifications(
    _ list: [DomainClassification],
    source: String,
    obsMap: [String: CaptureObservation] = [:]
  ) {
    let parentBare = effectiveParentHost.map { DomainNormalizer.stripWildcard($0) }
    let dismissed = Set((parentRule?.dismissedDependencies ?? []).map { DomainNormalizer.stripWildcard($0) })
    let existingRules = store.activeProfile.rules

    var byID = Dictionary(uniqueKeysWithValues: candidates.map { ($0.id, $0) })

    for cls in list {
      if let p = parentBare, cls.host == p || cls.suggestedTarget == p { continue }
      if dismissed.contains(cls.host) || dismissed.contains(cls.suggestedTarget) { continue }
      let obs = obsMap[cls.host]
      let key = cls.suggestedTarget
      let coveredByBlock = DomainClassifier.isCoveredBy(host: cls.host, rules: existingRules, action: .block)
      let coveredByVPN = DomainClassifier.isCoveredBy(host: cls.host, rules: existingRules, action: .vpn)

      if let existing = byID[key] {
        if let obs {
          byID[key] = ReviewCandidateItem(
            id: existing.id,
            classification: existing.classification,
            selected: existing.selected,
            useExactOverride: existing.useExactOverride,
            source: existing.source,
            failureCount: max(existing.failureCount, obs.failureCount),
            hasECH: existing.hasECH || obs.hasECH,
            dohSuspected: existing.dohSuspected || obs.dohSuspected,
            coveredByBlock: coveredByBlock,
            coveredByVPN: coveredByVPN
          )
        }
        continue
      }

      byID[key] = ReviewCandidateItem(
        id: key,
        classification: cls,
        selected: cls.preselected && !coveredByBlock && !coveredByVPN,
        useExactOverride: false,
        source: source,
        failureCount: obs?.failureCount ?? 0,
        hasECH: obs?.hasECH ?? false,
        dohSuspected: obs?.dohSuspected ?? false,
        coveredByBlock: coveredByBlock,
        coveredByVPN: coveredByVPN
      )
    }

    candidates = byID.values.sorted { a, b in
      if a.classification.tier != b.classification.tier {
        return tierSortOrder(a.classification.tier) < tierSortOrder(b.classification.tier)
      }
      return a.effectiveTarget < b.effectiveTarget
    }
  }

  private func selectAllSafe() {
    for idx in candidates.indices {
      let item = candidates[idx]
      if item.classification.tier != .excludedKeepOnVPN
        && !item.coveredByBlock
        && !item.coveredByVPN
      {
        candidates[idx].selected = true
      }
    }
  }

  private func dismissCandidate(_ item: ReviewCandidateItem) {
    let bare = DomainNormalizer.stripWildcard(item.classification.host)
    candidates.removeAll { $0.id == item.id }
    guard !bare.isEmpty else { return }
    if var p = parentRule {
      var set = Set(p.dismissedDependencies.map { DomainNormalizer.stripWildcard($0) })
      set.insert(bare)
      p.dismissedDependencies = set.sorted()
      store.updateRule(p)
    } else {
      pendingDismissedHosts.insert(bare)
    }
  }

  private func resetDismissedDependencies(for rule: RuleDTO) {
    var updated = rule
    updated.dismissedDependencies = []
    store.updateRule(updated)
  }

  private func clearAllSelection() {
    for idx in candidates.indices {
      candidates[idx].selected = false
    }
  }

  private func applyDiscoverSelections() {
    stopCaptureIfRunning(revert: true)
    var updated = store.activeProfile
    let sanitizedURL = normalizeScanURL(scanURLInput).flatMap { URLSanitizer.sanitize($0)?.sanitized }
    let now = Date()

    var parentIDString: String? = parentRule?.id
    var parentAction: RuleAction = parentRule?.action ?? newRuleAction
    var parentGroup: String = parentRule?.group ?? newRuleGroup
    var parentDNS: DNSMode = parentRule?.dnsMode ?? newRuleDNSMode

    // Create parent rule if adding new
    if parentIDString == nil, let host = effectiveParentHost {
      if let existing = updated.rules.first(where: { DomainNormalizer.stripWildcard($0.target) == host }) {
        parentIDString = existing.id
        parentAction = existing.action
        parentGroup = existing.group
        parentDNS = existing.dnsMode
      } else {
        guard updated.rules.count < AppConstants.maxRules else { return }
        let newParent = RuleDTO(
          target: host,
          action: parentAction,
          kind: .domain,
          enabled: true,
          group: parentGroup,
          dnsMode: parentDNS,
          origin: .manual,
          independentlyPinned: true,
          sourceURL: sanitizedURL,
          dismissedDependencies: pendingDismissedHosts.sorted()
        )
        updated.rules.append(newParent)
        parentIDString = newParent.id
      }
    }

    guard let pid = parentIDString, let parentUUID = UUID(uuidString: pid),
      let parentIdx = updated.rules.firstIndex(where: { $0.id == pid })
    else { return }

    if let sanitizedURL {
      updated.rules[parentIdx].sourceURL = sanitizedURL
    }

    // Preserve any explicitly dismissed items (never auto-dump unchecked candidates!).
    if !pendingDismissedHosts.isEmpty {
      var dismissedSet = Set(updated.rules[parentIdx].dismissedDependencies.map { DomainNormalizer.stripWildcard($0) })
      dismissedSet.formUnion(pendingDismissedHosts)
      updated.rules[parentIdx].dismissedDependencies = dismissedSet.sorted()
      pendingDismissedHosts.removeAll()
    }

    // Add selected candidates (skipping conflicting .block/.vpn rules with a clear warning).
    let via = directProbeUsed ? "direct_probe" : (stageTab == .liveCapture ? "live_capture" : "static_scan")
    var skippedConflicts: [String] = []
    for item in candidates where item.selected {
      let target = item.effectiveTarget
      let kind = item.effectiveKind
      let targetBare = DomainNormalizer.stripWildcard(target)

      if let existingIdx = updated.rules.firstIndex(where: {
        $0.target == target && $0.action == parentAction
      }) {
        if !updated.rules[existingIdx].parentRuleIDs.contains(parentUUID) {
          updated.rules[existingIdx].parentRuleIDs.append(parentUUID)
        }
        continue
      }

      let hasConflictingRule = updated.rules.contains { existing in
        existing.action != parentAction
          && (existing.action == .block || existing.action == .vpn)
          && (DomainNormalizer.stripWildcard(existing.target) == targetBare
            || (existing.kind == .domain && targetBare.hasSuffix("." + existing.target)))
      }
      if hasConflictingRule || item.coveredByBlock || item.coveredByVPN {
        skippedConflicts.append(target)
        continue
      }

      guard updated.rules.count < AppConstants.maxRules else { break }
      let child = RuleDTO(
        target: target,
        action: parentAction,
        kind: kind,
        enabled: true,
        group: parentGroup,
        dnsMode: parentDNS,
        origin: .discoveredAuto,
        independentlyPinned: false,
        parentRuleIDs: [parentUUID],
        dependencyMetadata: DependencyMetadata(
          discoveredVia: via,
          riskTier: item.classification.tier.rawValue,
          lastScannedAt: now
        )
      )
      updated.rules.append(child)
    }

    updated.rules = RuleGraphValidator.validate(updated.rules).rules
    store.activeProfile = updated
    store.saveSettings()
    if !skippedConflicts.isEmpty {
      let list = skippedConflicts.joined(separator: ", ")
      store.statusBannerMessage = store.t(
        "موارد دارای تعارض با قوانین Block/VPN رد شدند و اضافه نشدند: \(list)",
        "Skipped candidate(s) conflicting with existing Block/VPN rules: \(list)"
      )
    }
    Task { await store.applyRulesIfArmed() }
    dismiss()
  }

  private func startBatchScan(_ scannable: [RuleDTO]) {
    let selectedRules = scannable.filter { batchSelectedRuleIDs.contains($0.id) }
    guard !selectedRules.isEmpty else { return }
    batchRunning = true
    batchResults = []
    batchSelectedNewTargets = [:]
    let allRules = store.activeProfile.rules

    batchTask = Task {
      let results = await BatchScanner.scanBatch(rules: selectedRules, allRules: allRules)
      if !Task.isCancelled {
        await MainActor.run {
          self.batchResults = results
          self.batchRunning = false
        }
      }
    }
  }

  private func cancelBatchScan() {
    batchTask?.cancel()
    batchTask = nil
    batchRunning = false
  }

  private func applyBatchSelections() {
    var updated = store.activeProfile
    let now = Date()
    var skippedConflicts: [String] = []

    for res in batchResults {
      guard let selectedTargets = batchSelectedNewTargets[res.ruleID],
        !selectedTargets.isEmpty,
        let parentUUID = UUID(uuidString: res.ruleID),
        let parent = updated.rules.first(where: { $0.id == res.ruleID }),
        let diff = res.diff
      else { continue }

      for cls in diff.newCandidates where selectedTargets.contains(cls.suggestedTarget) {
        guard updated.rules.count < AppConstants.maxRules else { break }
        if updated.rules.contains(where: { $0.target == cls.suggestedTarget && $0.action == parent.action }) {
          continue
        }
        let targetBare = DomainNormalizer.stripWildcard(cls.suggestedTarget)
        let hasConflict = updated.rules.contains { existing in
          existing.action != parent.action
            && (existing.action == .block || existing.action == .vpn)
            && (DomainNormalizer.stripWildcard(existing.target) == targetBare
              || (existing.kind == .domain && targetBare.hasSuffix("." + existing.target)))
        }
        if hasConflict {
          skippedConflicts.append(cls.suggestedTarget)
          continue
        }
        updated.rules.append(
          RuleDTO(
            target: cls.suggestedTarget,
            action: parent.action,
            kind: cls.suggestedKind,
            enabled: true,
            group: parent.group,
            dnsMode: parent.dnsMode,
            origin: .discoveredAuto,
            independentlyPinned: false,
            parentRuleIDs: [parentUUID],
            dependencyMetadata: DependencyMetadata(
              discoveredVia: "batch_static_scan",
              riskTier: cls.tier.rawValue,
              lastScannedAt: now
            )
          )
        )
      }
    }

    updated.rules = RuleGraphValidator.validate(updated.rules).rules
    store.activeProfile = updated
    store.saveSettings()
    if !skippedConflicts.isEmpty {
      let list = skippedConflicts.joined(separator: ", ")
      store.statusBannerMessage = store.t(
        "موارد دارای تعارض با قوانین Block/VPN رد شدند و اضافه نشدند: \(list)",
        "Skipped batch candidate(s) conflicting with existing Block/VPN rules: \(list)"
      )
    }
    Task { await store.applyRulesIfArmed() }
    dismiss()
  }

  // MARK: - Helpers

  private func warningBanner(color: Color, icon: String, text: String) -> some View {
    HStack(spacing: 8) {
      Image(systemName: icon)
        .foregroundColor(color)
        .font(.system(size: 13))
      Text(text)
        .font(.system(size: 11))
        .fixedSize(horizontal: false, vertical: true)
      Spacer(minLength: 0)
    }
    .padding(9)
    .background(color.opacity(0.1))
    .cornerRadius(7)
  }

  private func tierColor(_ tier: DomainRiskTier) -> Color {
    switch tier {
    case .dedicatedSisterAsset: return .green
    case .sharedMultiTenantInfra: return .orange
    case .paymentGateway: return .blue
    case .thirdPartyStandard: return .secondary
    case .excludedKeepOnVPN: return .red
    }
  }

  private func tierSortOrder(_ tier: DomainRiskTier) -> Int {
    switch tier {
    case .dedicatedSisterAsset: return 0
    case .paymentGateway: return 1
    case .sharedMultiTenantInfra: return 2
    case .thirdPartyStandard: return 3
    case .excludedKeepOnVPN: return 4
    }
  }

  private func auditIcon(_ kind: AuditFindingKind) -> String {
    switch kind {
    case .redundantSubdomain: return "arrow.triangle.merge"
    case .legacyUnlinkedSibling: return "link.badge.plus"
    case .riskySharedInfraOrTracker: return "exclamationmark.triangle"
    case .precedenceConflict: return "exclamationmark.shield"
    }
  }

  private func auditColor(_ kind: AuditFindingKind) -> Color {
    switch kind {
    case .redundantSubdomain: return .blue
    case .legacyUnlinkedSibling: return .teal
    case .riskySharedInfraOrTracker: return .orange
    case .precedenceConflict: return .red
    }
  }
}
