import AppKit
import Foundation
import Network

enum MainSection: String, CaseIterable, Identifiable {
  case overview
  case destinations
  case compatibility
  case diagnostics

  var id: String { rawValue }
}

enum DestinationsTab: String, CaseIterable, Identifiable {
  case domains
  case applications

  var id: String { rawValue }
}

@MainActor
final class Store: ObservableObject {
  @Published var settings = AppSettings()
  @Published var daemonStatus = DaemonStatus()
  @Published var localSnapshot = LocalNetworkSnapshot(
    activeVPN: ActiveVPNInfo(kind: .none, name: "None"),
    physicalInterface: nil,
    physicalGateway: nil,
    littleSnitchDetected: false,
    hasPhysicalIPv6: false
  )
  @Published var daemonReachable = false
  @Published var daemonErrorMessage: String?
  @Published var statusBannerMessage: String?
  @Published var browserRefreshNotice: String?
  @Published var dnsPoisoningNotice: String?
  @Published var migrationNotice: String?

  @Published var selectedSection: MainSection = .overview
  @Published var destinationsTab: DestinationsTab = .domains
  @Published var ruleSearchText = ""
  @Published var selectedRuleGroup = "ALL"
  @Published var showPresets = true
  @Published var logLevelFilter = "ALL"
  @Published var quickAddInput = ""
  @Published var quickAddError: String?
  @Published var excludedAppDiscovery: [DiscoveredApp] = []
  @Published var excludedAppError: String?
  @Published var busy = false
  @Published var hiddenDock = UserDefaults.standard.bool(forKey: "hideDock")
  @Published var isUIVisible = false

  @Published var logs: [DaemonLogEntry] = []
  @Published var logsLoading = false
  @Published var logsError: String?
  @Published var uninstalledNotice: String?
  @Published var discoveredVPNBypassDomains: [String] = []
  @Published var lastVPNBypassScanOK: Bool = true
  @Published var hasCompletedVPNBypassScan: Bool = false
  @Published var vpnBypassError: String?

  let daemonClient: DaemonClient
  let verifier = EgressVerifier()
  var onMenuChange: (() -> Void)?

  private var loadedSchemaTooNew = false

  private let fm = FileManager.default
  private let appSupportDir: URL
  private let settingsURL: URL
  private var settingsV5BackupURL: URL {
    appSupportDir.appendingPathComponent("settings.v5.backup.json")
  }
  private var pathMonitor: NWPathMonitor?
  private var pathUpdateDebounceTask: Task<Void, Never>?
  private var eventStream: EventStreamHandle?
  private var reconnectTask: Task<Void, Never>?
  private var reconnectDelayNs: UInt64 = 500_000_000
  private var streamUnsupported = false
  private var mainWindowOpen = false
  private var popoverOpen = false
  private var lastReportedUIActive = false
  private var wakeObserver: NSObjectProtocol?
  private var launchObserver: NSObjectProtocol?
  private var terminateObserver: NSObjectProtocol?
  private var dismissedDNSWarningKeys: Set<String> = []
  private var lastMatchedDNSWarningKey: String?
  private var lastDNSWarningRawMessage: String?
  private var userDisabledAutoEnable = false
  private var lastVPNKindForAutoEnable: ActiveVPNKind = .none
  private var lastThrottledRefreshDate: Date = .distantPast
  private var applyInFlight = false
  private var applyPendingDirty = false
  private var strictUnlistedRequestSeq: UInt64 = 0

  init(
    appSupportDir customDir: URL? = nil,
    monitor: Bool = true,
    daemonClient: DaemonClient = DaemonClient()
  ) {
    self.daemonClient = daemonClient
    let base = customDir ?? fm.homeDirectoryForCurrentUser.appendingPathComponent(
      "Library/Application Support/DirectRoute3", isDirectory: true)
    self.appSupportDir = base
    self.settingsURL = base.appendingPathComponent("settings.json")

    loadAndMigrateSettings()
    guard monitor else { return }
    startMonitoring()
    Task {
      await LoginItemManager.syncIfNeeded(enabled: settings.launchAtLogin)
      await refreshLocalSnapshot()
      await rescanVPNBypassDomains()
    }
  }

  deinit {
    pathMonitor?.cancel()
    pathUpdateDebounceTask?.cancel()
    eventStream?.cancel()
    reconnectTask?.cancel()
    if let wakeObserver {
      NSWorkspace.shared.notificationCenter.removeObserver(wakeObserver)
    }
    if let launchObserver {
      NSWorkspace.shared.notificationCenter.removeObserver(launchObserver)
    }
    if let terminateObserver {
      NSWorkspace.shared.notificationCenter.removeObserver(terminateObserver)
    }
  }

  // MARK: - Computed Helpers

  var fa: Bool { settings.persian }

  func t(_ persian: String, _ english: String) -> String {
    L10n.t(fa, persian, english)
  }

  var activeProfile: ProfileModel {
    get { settings.profiles[settings.selected] }
    set { settings.profiles[settings.selected] = newValue }
  }

  var enabledRuleCount: Int {
    RuleCompiler.effectivelyEnabledRuleIDs(for: activeProfile.rules).count
  }

  var enabledVPNRuleCount: Int {
    let effectiveIDs = RuleCompiler.effectivelyEnabledRuleIDs(for: activeProfile.rules)
    return activeProfile.rules.filter { $0.action == .vpn && effectiveIDs.contains($0.id) }.count
  }

  var totalRuleCount: Int {
    activeProfile.rules.count
  }

  var enabledExcludedAppCount: Int {
    activeProfile.excludedApps.filter(\.enabled).count
  }

  var runningExcludedAppCount: Int {
    guard daemonReachable, let statuses = daemonStatus.excludedAppStatuses else { return 0 }
    let enabledIDs = Set(activeProfile.excludedApps.filter(\.enabled).map(\.id))
    return statuses.filter { $0.state == .running && enabledIDs.contains($0.appID) }.count
  }

  func excludedAppStatus(for id: String) -> ExcludedAppRuntimeStatus? {
    daemonStatus.excludedAppStatuses?.first(where: { $0.appID == id })
  }

  var isArmed: Bool {
    daemonReachable && (daemonStatus.enabled || daemonStatus.state == .armed)
  }

  var isStrictKillSwitchActive: Bool {
    settings.strictKillSwitch || daemonStatus.strictKillSwitch
  }

  var isTransitioningOrRetrying: Bool {
    daemonReachable
      && (daemonStatus.transitionGraceActive
        || daemonStatus.vpnDegraded
        || daemonStatus.state == .reconciling
        || daemonStatus.state == .retrying)
  }

  var userVPNBypassDomains: [String] {
    var set = Set<String>()
    for d in settings.vpnBypassDomains {
      if let norm = VPNConfigDiscovery.normalizeAcceptedDomain(d) {
        set.insert(norm)
      }
    }
    return set.sorted()
  }

  var effectiveVPNBypassDomains: [String] {
    var set = Set<String>(userVPNBypassDomains)
    for d in discoveredVPNBypassDomains {
      if let norm = VPNConfigDiscovery.normalizeAcceptedDomain(d) {
        set.insert(norm)
      }
    }
    return set.sorted()
  }

  private var wireVPNBypassScanOK: Bool? {
    hasCompletedVPNBypassScan ? lastVPNBypassScanOK : nil
  }

  private var wireDiscoveredVPNBypassDomains: [String]? {
    hasCompletedVPNBypassScan ? discoveredVPNBypassDomains : nil
  }

  var effectiveVPN: ActiveVPNInfo {
    if daemonReachable && daemonStatus.activeVPN.kind != .none {
      return daemonStatus.activeVPN
    }
    return localSnapshot.activeVPN
  }

  var effectivePhysicalInterface: String? {
    daemonReachable ? (daemonStatus.physicalInterface ?? localSnapshot.physicalInterface)
      : localSnapshot.physicalInterface
  }

  var effectivePhysicalGateway: String? {
    daemonReachable ? (daemonStatus.physicalGateway ?? localSnapshot.physicalGateway)
      : localSnapshot.physicalGateway
  }

  var effectiveLittleSnitchDetected: Bool {
    (daemonReachable && daemonStatus.littleSnitchDetected) || localSnapshot.littleSnitchDetected
  }

  var displayedErrorBanner: String? {
    if let banner = statusBannerMessage {
      return Self.isDNSPoisoningMessage(banner) ? nil : banner
    }
    if daemonReachable && daemonStatus.vpnDegraded {
      return t(
        "تونل VPN ظاهراً متصل است ولی ترافیک عبور نمی‌کند (حالت ایمن فعال). دیمن در حال بررسی خودکار بازیابی است؛ در صورت نیاز می‌توانید موقتاً غیرفعال کنید.",
        "VPN tunnel appears connected but is not passing traffic (fail-closed active). DirectRoute is probing for automatic recovery; you can disarm temporarily if needed.")
    }
    if let err = daemonErrorMessage {
      return Self.isDNSPoisoningMessage(err) ? nil : err
    }
    return nil
  }

  // MARK: - Persistence & v0.6.0 -> v6 Atomic Migration

  /// Writes `data` atomically with `fsync` before renaming into place.
  nonisolated static func writeFileAtomicallyWithFsync(data: Data, to destination: URL) throws {
    let dir = destination.deletingLastPathComponent()
    let tmpURL = dir.appendingPathComponent(".\(destination.lastPathComponent).tmp.\(UUID().uuidString)")
    let fm = FileManager.default
    try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])

    let fd = Darwin.open(tmpURL.path, O_WRONLY | O_CREAT | O_TRUNC, 0o600)
    guard fd >= 0 else {
      throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
    }
    var writeError: Error?
    data.withUnsafeBytes { rawBuf in
      guard let base = rawBuf.baseAddress else { return }
      var sent = 0
      while sent < rawBuf.count {
        let n = Darwin.write(fd, base.advanced(by: sent), rawBuf.count - sent)
        if n > 0 {
          sent += n
        } else if n < 0 && errno == EINTR {
          continue
        } else {
          writeError = NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
          break
        }
      }
    }
    if writeError == nil && Darwin.fsync(fd) != 0 {
      writeError = NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
    }
    Darwin.close(fd)

    if let writeError {
      try? fm.removeItem(at: tmpURL)
      throw writeError
    }

    if Darwin.rename(tmpURL.path, destination.path) != 0 {
      let err = NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
      try? fm.removeItem(at: tmpURL)
      throw err
    }
    try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destination.path)
  }

  private func loadAndMigrateSettings() {
    do {
      try fm.createDirectory(
        at: appSupportDir, withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700])
      try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: appSupportDir.path)

      guard fm.fileExists(atPath: settingsURL.path) else {
        saveSettings()
        return
      }
      let data = try Data(contentsOf: settingsURL)
      let rawJSON = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
      let rawSchema = rawJSON?["schemaVersion"] as? Int

      // Refuse destructive overwrite if settings file comes from a newer schema version.
      if let rawSchema, rawSchema > AppSettings.currentSchemaVersion {
        self.loadedSchemaTooNew = true
        if let decoded = try? JSONDecoder().decode(AppSettings.self, from: data) {
          self.settings = decoded
        }
        statusBannerMessage = t(
          "فایل تنظیمات توسط نسخه جدیدتری (schema \(rawSchema)) ساخته شده است؛ برای جلوگیری از از دست رفتن داده‌ها، بازنویسی خودکار غیرفعال شد.",
          "Settings file uses a newer schema version (\(rawSchema)); automatic overwrite was disabled to prevent data loss.")
        return
      }

      var decoded = try JSONDecoder().decode(AppSettings.self, from: data)
      for pIdx in decoded.profiles.indices {
        decoded.profiles[pIdx].rules = RuleGraphValidator.validate(decoded.profiles[pIdx].rules).rules
      }
      self.settings = decoded

      if rawSchema == nil || rawSchema! < AppSettings.currentSchemaVersion {
        // Atomic v5 (or older) backup with fsync BEFORE writing migrated v6 settings.
        if !fm.fileExists(atPath: settingsV5BackupURL.path) {
          try Self.writeFileAtomicallyWithFsync(data: data, to: settingsV5BackupURL)
        }
        saveSettings()
        if rawSchema == nil || rawSchema! < 3 {
          migrationNotice = t(
            "تنظیمات و قوانین شما با موفقیت به نسخه جدید (تطبیق خودکار دامنه و زیردامنه‌ها و تنظیمات DNS) به‌روزرسانی شد.",
            "Your rules and settings were cleanly upgraded to v1.3.0 (Domain + Subdomain matching, DNS controls, and Per-App exclusions).")
        }
      }
    } catch {
      statusBannerMessage = error.localizedDescription
    }
  }

  func saveSettings() {
    guard !loadedSchemaTooNew else {
      return
    }
    do {
      try fm.createDirectory(
        at: appSupportDir, withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700])
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
      let data = try encoder.encode(settings)
      try Self.writeFileAtomicallyWithFsync(data: data, to: settingsURL)
    } catch {
      statusBannerMessage = error.localizedDescription
    }
  }

  // MARK: - Monitoring, Push IPC & UI Activity

  private func startMonitoring() {
    let monitor = NWPathMonitor()
    monitor.pathUpdateHandler = { [weak self] _ in
      Task { @MainActor [weak self] in
        self?.scheduleDebouncedPathRefresh()
      }
    }
    monitor.start(queue: DispatchQueue(label: "co.directroute.networkMonitor"))
    self.pathMonitor = monitor

    wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
      forName: NSWorkspace.didWakeNotification,
      object: nil,
      queue: .main
    ) { [weak self] _ in
      Task { @MainActor [weak self] in
        guard let self else { return }
        await self.refreshLocalSnapshot()
        if self.eventStream == nil {
          self.reconnectDelayNs = 500_000_000
          self.startEventStream()
        }
      }
    }

    launchObserver = NSWorkspace.shared.notificationCenter.addObserver(
      forName: NSWorkspace.didLaunchApplicationNotification,
      object: nil,
      queue: .main
    ) { [weak self] note in
      guard let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication,
        let bundlePath = app.bundleURL?.path
      else { return }
      let pid = Int(app.processIdentifier)
      Task { @MainActor [weak self] in
        guard let self, self.daemonReachable,
          Self.matchesEnabledExcludedApp(bundlePath: bundlePath, excludedApps: self.activeProfile.excludedApps)
        else { return }
        await self.daemonClient.sendAppLifecycleHint(pid: pid, bundlePath: bundlePath, launched: true)
      }
    }

    terminateObserver = NSWorkspace.shared.notificationCenter.addObserver(
      forName: NSWorkspace.didTerminateApplicationNotification,
      object: nil,
      queue: .main
    ) { [weak self] note in
      guard let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication,
        let bundlePath = app.bundleURL?.path
      else { return }
      let pid = Int(app.processIdentifier)
      Task { @MainActor [weak self] in
        guard let self, self.daemonReachable,
          Self.matchesEnabledExcludedApp(bundlePath: bundlePath, excludedApps: self.activeProfile.excludedApps)
        else { return }
        await self.daemonClient.sendAppLifecycleHint(pid: pid, bundlePath: bundlePath, launched: false)
      }
    }

    startEventStream()
  }

  private func scheduleDebouncedPathRefresh() {
    pathUpdateDebounceTask?.cancel()
    pathUpdateDebounceTask = Task { @MainActor [weak self] in
      try? await Task.sleep(nanoseconds: 500_000_000)
      guard !Task.isCancelled, let self else { return }
      await self.refreshLocalSnapshot()
      if !self.daemonReachable && self.eventStream == nil {
        self.reconnectDelayNs = 500_000_000
        self.startEventStream()
      }
    }
  }

  func refreshLocalSnapshot() async {
    let snap = await Task.detached(priority: .utility) {
      NetworkDiscovery.captureSnapshot()
    }.value
    self.localSnapshot = snap
  }

  func setWindowOpen(_ open: Bool) {
    guard mainWindowOpen != open else { return }
    mainWindowOpen = open
    syncUIActivityState()
  }

  func setPopoverOpen(_ open: Bool) {
    guard popoverOpen != open else { return }
    popoverOpen = open
    syncUIActivityState()
  }

  private func syncUIActivityState() {
    let active = mainWindowOpen || popoverOpen
    if isUIVisible != active {
      isUIVisible = active
    }
    guard active != lastReportedUIActive else { return }
    lastReportedUIActive = active
    if active {
      // Decouple panel/window open from synchronous pfctl/Discover scans.
      // UI renders immediately from the subscribe_events push stream; only a
      // lightweight refresh runs when >= 5s has elapsed since the last one.
      let now = Date()
      let shouldRefresh = now.timeIntervalSince(lastThrottledRefreshDate) >= 5.0
      if shouldRefresh {
        lastThrottledRefreshDate = now
      }
      Task {
        if self.eventStream == nil && !self.streamUnsupported {
          self.reconnectDelayNs = 500_000_000
          self.startEventStream()
        }
        if shouldRefresh && !self.daemonReachable {
          await self.refreshLocalSnapshot()
        }
        if self.daemonReachable, let st = try? await daemonClient.setUIActive(true) {
          self.applyDaemonStatus(st)
        }
      }
    } else {
      Task {
        if self.daemonReachable {
          _ = try? await daemonClient.setUIActive(false)
        }
      }
    }
  }

  private func startEventStream() {
    reconnectTask?.cancel()
    reconnectTask = nil
    eventStream?.cancel()
    streamUnsupported = false

    let handle = daemonClient.subscribeEvents(
      onStatus: { [weak self] status in
        Task { @MainActor [weak self] in
          guard let self else { return }
          self.reconnectDelayNs = 500_000_000
          self.applyDaemonStatus(status)
          if self.lastReportedUIActive {
            // Re-sync UI activity flag after reconnect so daemon uses UI-open cadence.
            _ = try? await self.daemonClient.setUIActive(true)
          }
        }
      },
      onDisconnect: { [weak self] err in
        Task { @MainActor [weak self] in
          self?.handleEventDisconnect(err)
        }
      }
    )
    self.eventStream = handle
  }

  private func handleEventDisconnect(_ err: DaemonError?) {
    eventStream = nil
    daemonReachable = false
    if let err {
      daemonErrorMessage = err.localizedMessage(fa: fa)
    }
    onMenuChange?()

    if case .remoteError(let code, _) = err, code == "unknown_method" {
      // Fallback one-shot status read for older daemons without subscribe_events.
      streamUnsupported = true
      Task { await self.refreshStatus() }
      return
    }

    scheduleReconnect()
  }

  private func scheduleReconnect() {
    guard reconnectTask == nil else { return }
    let delay = reconnectDelayNs
    reconnectDelayNs = min(reconnectDelayNs * 2, 5_000_000_000)
    reconnectTask = Task { @MainActor [weak self] in
      try? await Task.sleep(nanoseconds: delay)
      guard !Task.isCancelled, let self else { return }
      self.reconnectTask = nil
      if self.eventStream == nil {
        self.startEventStream()
      }
    }
  }

  private func applyDaemonStatus(_ status: DaemonStatus) {
    let wasOffline = !self.daemonReachable
    let prevVPNKind = self.lastVPNKindForAutoEnable
    self.daemonStatus = status
    self.daemonReachable = true
    self.daemonErrorMessage = status.lastError
    self.lastVPNKindForAutoEnable = status.activeVPN.kind
    if status.enabled || status.state == .armed {
      evaluateDNSPoisoningNotice(fromStatus: status)
    } else {
      evaluateDNSPoisoningNotice(fromStatus: nil)
    }

    // State-driven auto-enable: retry when IPC connects or a VPN appears,
    // stopping only after an explicit user toggle-off.
    let vpnAppeared = prevVPNKind == .none && status.activeVPN.kind != .none
    if wasOffline && hasCompletedVPNBypassScan {
      Task { await self.pushVPNBypassDiscoveryToDaemon() }
    }
    if settings.autoEnableOnLaunch
      && !userDisabledAutoEnable
      && (wasOffline || vpnAppeared)
      && !isArmed
      && !busy
      && (enabledRuleCount > 0 || enabledExcludedAppCount > 0)
    {
      Task { await self.enableSplitting() }
    }
    onMenuChange?()
  }

  func refreshStatus() async {
    await refreshLocalSnapshot()

    do {
      let status = try await daemonClient.getStatus()
      applyDaemonStatus(status)
      if eventStream == nil && !streamUnsupported {
        reconnectDelayNs = 500_000_000
        startEventStream()
      }
    } catch let err as DaemonError {
      self.daemonReachable = false
      self.daemonErrorMessage = err.localizedMessage(fa: fa)
      onMenuChange?()
    } catch {
      self.daemonReachable = false
      self.daemonErrorMessage = error.localizedDescription
      onMenuChange?()
    }
  }

  // MARK: - Master ON/OFF & Live Policy Sync

  func toggleMaster() {
    Task {
      if isArmed {
        await disableSplitting()
      } else {
        await enableSplitting()
      }
    }
  }

  func enableSplitting() async {
    guard !busy else { return }
    busy = true
    userDisabledAutoEnable = false
    statusBannerMessage = nil
    defer {
      busy = false
      onMenuChange?()
    }

    let validatedRules = RuleGraphValidator.validate(activeProfile.rules).rules
    if validatedRules != activeProfile.rules {
      var updated = activeProfile
      updated.rules = validatedRules
      activeProfile = updated
      saveSettings()
    }
    let compiled = RuleCompiler.compile(validatedRules)
    let enabledApps = activeProfile.excludedApps.filter(\.enabled)
    guard !compiled.wireRules.isEmpty || !enabledApps.isEmpty else {
      statusBannerMessage = t(
        "لطفاً ابتدا حداقل یک مقصد یا اپلیکیشن اضافه یا فعال کنید.",
        "Please add or enable at least one destination or excluded app first.")
      return
    }
    guard compiled.estimatedWireBytes <= DaemonClient.maxFrameBytes - 1024 else {
      statusBannerMessage = t(
        "اندازه قوانین فعال از سقف مجاز 1 مگابایت نزدیک یا بیشتر شده است.",
        "Compiled rules exceed the 1 MiB IPC frame limit.")
      return
    }

    do {
      let status = try await daemonClient.enable(
        rules: validatedRules,
        blockDoH: settings.blockDoH,
        strictUnlisted: settings.strictUnlisted,
        strictKillSwitch: settings.strictKillSwitch,
        customProxyPort: settings.customProxyPort,
        customDoHURL: settings.customDoHURL,
        customDoTHost: settings.customDoTHost,
        customDoHBootstrapIP: settings.customDoHBootstrapIP,
        vpnBypassDomains: userVPNBypassDomains,
        vpnBypassScanOK: wireVPNBypassScanOK,
        discoveredVPNBypassDomains: wireDiscoveredVPNBypassDomains,
        excludedApps: activeProfile.excludedApps
      )
      self.daemonStatus = status
      self.daemonReachable = true
      self.daemonErrorMessage = status.lastError
      if isArmed {
        updateBrowserRefreshNoticeIfNeeded()
        evaluateDNSPoisoningNotice(fromStatus: status)
      } else {
        evaluateDNSPoisoningNotice(fromStatus: nil)
      }
    } catch let err as DaemonError {
      if err.isOffline { daemonReachable = false }
      statusBannerMessage = err.localizedMessage(fa: fa)
      evaluateDNSPoisoningNotice(fromStatus: nil)
    } catch {
      statusBannerMessage = error.localizedDescription
      evaluateDNSPoisoningNotice(fromStatus: nil)
    }
  }

  func disableSplitting() async {
    guard !busy else { return }
    busy = true
    userDisabledAutoEnable = true
    statusBannerMessage = nil
    browserRefreshNotice = nil
    if let key = lastMatchedDNSWarningKey {
      dismissedDNSWarningKeys.insert(key)
    }
    dnsPoisoningNotice = nil
    lastMatchedDNSWarningKey = nil
    lastDNSWarningRawMessage = nil
    defer {
      busy = false
      onMenuChange?()
    }

    do {
      let status = try await daemonClient.disable()
      self.daemonStatus = status
      self.daemonReachable = true
      self.daemonErrorMessage = status.lastError
    } catch let err as DaemonError {
      if err.isOffline { daemonReachable = false }
      statusBannerMessage = err.localizedMessage(fa: fa)
    } catch {
      statusBannerMessage = error.localizedDescription
    }
  }

  /// Immediate Emergency Disarm bypassing cached armed/busy checks (e.g. strictKillSwitch escape hatch).
  func emergencyDisarm() async {
    userDisabledAutoEnable = true
    statusBannerMessage = nil
    browserRefreshNotice = nil
    dnsPoisoningNotice = nil
    defer { onMenuChange?() }
    do {
      let status = try await daemonClient.disable()
      self.daemonStatus = status
      self.daemonReachable = true
      self.daemonErrorMessage = status.lastError
    } catch {
      await daemonClient.disarmForQuit(timeoutSeconds: 1.5)
      await refreshStatus()
    }
  }

  func disableSplittingForQuit() async {
    await daemonClient.disarmForQuit(timeoutSeconds: 5.0)
  }

  func applyRulesIfArmed() async {
    guard isArmed else {
      onMenuChange?()
      return
    }
    if applyInFlight {
      applyPendingDirty = true
      return
    }
    applyInFlight = true
    defer { applyInFlight = false }

    repeat {
      applyPendingDirty = false
      guard isArmed else {
        onMenuChange?()
        return
      }
      let validatedRules = RuleGraphValidator.validate(activeProfile.rules).rules
      if validatedRules != activeProfile.rules {
        var updated = activeProfile
        updated.rules = validatedRules
        activeProfile = updated
        saveSettings()
      }
      let compiled = RuleCompiler.compile(validatedRules)
      if compiled.estimatedWireBytes > DaemonClient.maxFrameBytes - 1024 {
        statusBannerMessage = t(
          "اندازه قوانین فعال از سقف مجاز 1 مگابایت نزدیک یا بیشتر شده است.",
          "Compiled rules exceed the 1 MiB IPC frame limit.")
        return
      }
      do {
        let status = try await daemonClient.applyRules(
          rules: validatedRules,
          blockDoH: settings.blockDoH,
          strictKillSwitch: settings.strictKillSwitch,
          customProxyPort: settings.customProxyPort,
          customDoHURL: settings.customDoHURL,
          customDoTHost: settings.customDoTHost,
          customDoHBootstrapIP: settings.customDoHBootstrapIP,
          vpnBypassDomains: userVPNBypassDomains,
          vpnBypassScanOK: wireVPNBypassScanOK,
          discoveredVPNBypassDomains: wireDiscoveredVPNBypassDomains,
          excludedApps: activeProfile.excludedApps
        )
        self.daemonStatus = status
        self.daemonReachable = true
        self.daemonErrorMessage = status.lastError
        updateBrowserRefreshNoticeIfNeeded()
        evaluateDNSPoisoningNotice(fromStatus: status)
        onMenuChange?()
      } catch let err as DaemonError {
        if err.isOffline { daemonReachable = false }
        statusBannerMessage = err.localizedMessage(fa: fa)
        evaluateDNSPoisoningNotice(fromStatus: nil)
        return
      } catch {
        statusBannerMessage = error.localizedDescription
        evaluateDNSPoisoningNotice(fromStatus: nil)
        return
      }
    } while applyPendingDirty
  }

  // MARK: - Rule & Profile Editing

  @discardableResult
  func addQuickRule(
    rawInput: String? = nil,
    action: RuleAction = .direct,
    group: String = "General",
    preserveExact: Bool = false,
    dnsMode: DNSMode = .auto
  ) -> Bool {
    let source = rawInput ?? quickAddInput
    let lines = source
      .components(separatedBy: CharacterSet.newlines.union(CharacterSet(charactersIn: ",")))
      .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
      .filter { !$0.isEmpty }

    guard !lines.isEmpty else {
      quickAddError = t("یک دامنه یا آدرس IP وارد کنید.", "Enter a domain or IP address.")
      return false
    }

    var normalizedTargets: [NormalizedRuleTarget] = []
    for line in lines {
      guard let parsed = RuleTargetNormalizer.parse(line, preserveExact: preserveExact) else {
        quickAddError = t(
          "«\(line)» معتبر نیست. نمونه: example.com یا *.example.com",
          "\"\(line)\" is not valid. Example: example.com or *.example.com")
        return false
      }
      normalizedTargets.append(parsed)
    }

    var updated = activeProfile
    let existing = Set(updated.rules.map(\.target))
    var addedCount = 0
    for item in normalizedTargets where !existing.contains(item.target) {
      if updated.rules.count >= AppConstants.maxRules {
        quickAddError = t(
          "حداکثر \(AppConstants.maxRules) قانون در هر پروفایل مجاز است.",
          "Maximum \(AppConstants.maxRules) rules per profile.")
        return false
      }
      updated.rules.append(
        RuleDTO(
          target: item.target,
          action: action,
          kind: item.kind,
          enabled: true,
          group: group,
          dnsMode: dnsMode))
      addedCount += 1
    }

    if addedCount == 0 {
      quickAddError = t("این مورد از قبل در فهرست وجود دارد.", "Already in your destination list.")
      return false
    }

    activeProfile = updated
    saveSettings()
    if rawInput == nil { quickAddInput = "" }
    quickAddError = nil
    Task { await applyRulesIfArmed() }
    return true
  }

  func updateRule(_ rule: RuleDTO) {
    var updated = activeProfile
    guard let idx = updated.rules.firstIndex(where: { $0.id == rule.id }) else { return }
    updated.rules[idx] = rule
    updated.rules = RuleGraphValidator.validate(updated.rules).rules
    activeProfile = updated
    saveSettings()
    Task { await applyRulesIfArmed() }
  }

  /// Returns non-independently-pinned child rules whose only parent is `ruleID`.
  func unsharedOrphans(deleting ruleID: String) -> [RuleDTO] {
    RuleCompiler.unsharedOrphans(deleting: ruleID, in: activeProfile.rules)
  }

  func deleteRule(id: String) {
    var updated = activeProfile
    updated.rules.removeAll { $0.id == id }
    updated.rules = RuleGraphValidator.validate(updated.rules).rules
    activeProfile = updated
    saveSettings()
    Task { await applyRulesIfArmed() }
  }

  // MARK: - Per-App Exclusion CRUD

  func refreshDiscoveredApps() {
    Task {
      let apps = await Task.detached(priority: .utility) {
        AppDiscovery.discoverApps()
      }.value
      self.excludedAppDiscovery = apps
    }
  }

  @discardableResult
  func addExcludedApp(_ app: DiscoveredApp) -> Bool {
    if app.isBlockedSafari {
      excludedAppError = L10n.safariBlockedReason(fa: fa)
      return false
    }
    if app.isProtectedSystem {
      excludedAppError = L10n.appPathError(.protectedSystem, fa: fa)
      return false
    }
    guard case .success(let canonical) = AppDiscovery.canonicalizeAndValidate(path: app.canonicalPath) else {
      excludedAppError = L10n.appPathError(.tempDirectory, fa: fa)
      return false
    }
    var updated = activeProfile
    guard updated.excludedApps.count < ExcludedAppDTO.maxPerProfile else {
      excludedAppError = t(
        "حداکثر ۳۲ اپلیکیشن در هر پروفایل قابل استثنا شدن است.",
        "Maximum 32 excluded apps per profile."
      )
      return false
    }
    if updated.excludedApps.contains(where: { $0.bundlePath.lowercased() == canonical.lowercased() }) {
      excludedAppError = t(
        "این اپلیکیشن از قبل در فهرست استثناها وجود دارد.",
        "This app is already in your excluded apps list."
      )
      return false
    }
    let dto = ExcludedAppDTO(
      enabled: true,
      displayName: app.displayName,
      bundleID: app.bundleID,
      bundlePath: canonical,
      matchScope: .bundleTree,
      teamID: app.teamID,
      dnsMode: .auto,
      includeSubprocesses: true
    )
    updated.excludedApps.append(dto)
    activeProfile = updated
    excludedAppError = nil
    saveSettings()
    Task { await applyRulesIfArmed() }
    return true
  }

  @discardableResult
  func addExcludedApp(url: URL) -> Bool {
    switch AppDiscovery.canonicalizeAndValidate(url: url) {
    case .failure(let err):
      excludedAppError = L10n.appPathError(err, fa: fa)
      return false
    case .success(let canonical):
      let canonicalURL = URL(fileURLWithPath: canonical, isDirectory: true)
      guard let app = AppDiscovery.inspectBundle(at: canonicalURL, isRunning: false, allowSafari: true) else {
        excludedAppError = L10n.appPathError(.notAnAppBundle, fa: fa)
        return false
      }
      return addExcludedApp(app)
    }
  }

  func updateExcludedApp(_ dto: ExcludedAppDTO) {
    var updated = activeProfile
    guard let idx = updated.excludedApps.firstIndex(where: { $0.id == dto.id }) else { return }
    updated.excludedApps[idx] = dto
    activeProfile = updated
    saveSettings()
    Task { await applyRulesIfArmed() }
  }

  func removeExcludedApp(id: String) {
    var updated = activeProfile
    updated.excludedApps.removeAll { $0.id == id }
    activeProfile = updated
    saveSettings()
    Task { await applyRulesIfArmed() }
  }

  @discardableResult
  func relinkExcludedApp(id: String, newURL: URL) -> Bool {
    switch AppDiscovery.canonicalizeAndValidate(url: newURL) {
    case .failure(let err):
      excludedAppError = L10n.appPathError(err, fa: fa)
      return false
    case .success(let canonical):
      let canonicalURL = URL(fileURLWithPath: canonical, isDirectory: true)
      guard let app = AppDiscovery.inspectBundle(at: canonicalURL, isRunning: false, allowSafari: true) else {
        excludedAppError = L10n.appPathError(.notAnAppBundle, fa: fa)
        return false
      }
      if app.isBlockedSafari {
        excludedAppError = L10n.safariBlockedReason(fa: fa)
        return false
      }
      if app.isProtectedSystem {
        excludedAppError = L10n.appPathError(.protectedSystem, fa: fa)
        return false
      }
      var updated = activeProfile
      guard let idx = updated.excludedApps.firstIndex(where: { $0.id == id }) else { return false }
      if updated.excludedApps.contains(where: {
        $0.id != id && $0.bundlePath.lowercased() == app.canonicalPath.lowercased()
      }) {
        excludedAppError = t(
          "این اپلیکیشن از قبل در فهرست استثناها وجود دارد.",
          "This app is already in your excluded apps list."
        )
        return false
      }
      updated.excludedApps[idx].displayName = app.displayName
      updated.excludedApps[idx].bundleID = app.bundleID
      updated.excludedApps[idx].bundlePath = app.canonicalPath
      updated.excludedApps[idx].teamID = app.teamID
      activeProfile = updated
      excludedAppError = nil
      saveSettings()
      Task { await applyRulesIfArmed() }
      return true
    }
  }

  func setLanguage(persian: Bool) {
    settings.persian = persian
    saveSettings()
    if browserRefreshNotice != nil {
      updateBrowserRefreshNoticeIfNeeded()
    }
    if let raw = lastDNSWarningRawMessage, dnsPoisoningNotice != nil {
      dnsPoisoningNotice = localizedDNSPoisoningMessage(from: raw)
    }
    onMenuChange?()
  }

  func setBlockDoH(_ value: Bool) {
    settings.blockDoH = value
    saveSettings()
    Task { await applyRulesIfArmed() }
  }

  func setStrictUnlisted(_ value: Bool) {
    let needsDaemonSync = isArmed || (!value && daemonReachable && daemonStatus.strictUnlisted)
    guard needsDaemonSync else {
      settings.strictUnlisted = value
      saveSettings()
      if !value {
        statusBannerMessage = nil
      }
      onMenuChange?()
      return
    }

    if !value {
      statusBannerMessage = nil
    }
    let previousValue = settings.strictUnlisted
    Task {
      await syncStrictUnlisted(value, previousValue: previousValue)
    }
  }

  /// Syncs `strictUnlisted` with the daemon. Turning OFF (`false`) bypasses `busy`
  /// and dispatches immediately on `controlQueue` so recovery cannot stall behind
  /// slow `ioQueue` probes. Disk/UI are only updated after daemon confirmation.
  func syncStrictUnlisted(_ value: Bool, previousValue: Bool) async {
    strictUnlistedRequestSeq &+= 1
    let seq = strictUnlistedRequestSeq
    defer { onMenuChange?() }

    if value && busy {
      statusBannerMessage = t(
        "عملیات دیگری در حال انجام است؛ تغییر حالت strictUnlisted اعمال نشد.",
        "Another operation is in progress; strictUnlisted was not enabled.")
      return
    }

    let validatedRules = RuleGraphValidator.validate(activeProfile.rules).rules
    if validatedRules != activeProfile.rules {
      var updated = activeProfile
      updated.rules = validatedRules
      activeProfile = updated
      saveSettings()
    }
    let compiled = RuleCompiler.compile(validatedRules)
    let enabledApps = activeProfile.excludedApps.filter(\.enabled)
    if value && compiled.wireRules.isEmpty && enabledApps.isEmpty {
      statusBannerMessage = t(
        "لطفاً ابتدا حداقل یک مقصد یا اپلیکیشن اضافه یا فعال کنید.",
        "Please add or enable at least one destination or excluded app first.")
      return
    }
    guard compiled.estimatedWireBytes <= DaemonClient.maxFrameBytes - 1024 else {
      statusBannerMessage = t(
        "اندازه قوانین فعال از سقف مجاز 1 مگابایت نزدیک یا بیشتر شده است.",
        "Compiled rules exceed the 1 MiB IPC frame limit.")
      return
    }

    do {
      let status: DaemonStatus
      if !value {
        status = try await daemonClient.enableOnControlQueue(
          rules: validatedRules,
          blockDoH: settings.blockDoH,
          strictUnlisted: false,
          strictKillSwitch: settings.strictKillSwitch,
          customProxyPort: settings.customProxyPort,
          customDoHURL: settings.customDoHURL,
          customDoTHost: settings.customDoTHost,
          customDoHBootstrapIP: settings.customDoHBootstrapIP,
          vpnBypassDomains: userVPNBypassDomains,
          vpnBypassScanOK: wireVPNBypassScanOK,
          discoveredVPNBypassDomains: wireDiscoveredVPNBypassDomains,
          excludedApps: activeProfile.excludedApps
        )
      } else {
        status = try await daemonClient.enable(
          rules: validatedRules,
          blockDoH: settings.blockDoH,
          strictUnlisted: true,
          strictKillSwitch: settings.strictKillSwitch,
          customProxyPort: settings.customProxyPort,
          customDoHURL: settings.customDoHURL,
          customDoTHost: settings.customDoTHost,
          customDoHBootstrapIP: settings.customDoHBootstrapIP,
          vpnBypassDomains: userVPNBypassDomains,
          vpnBypassScanOK: wireVPNBypassScanOK,
          discoveredVPNBypassDomains: wireDiscoveredVPNBypassDomains,
          excludedApps: activeProfile.excludedApps
        )
      }
      self.daemonStatus = status
      self.daemonReachable = true
      self.daemonErrorMessage = status.lastError
      guard seq == strictUnlistedRequestSeq else { return }

      if status.strictUnlisted == value {
        settings.strictUnlisted = value
        saveSettings()
        if !value {
          statusBannerMessage = nil
        }
      } else {
        settings.strictUnlisted = status.strictUnlisted
        saveSettings()
        statusBannerMessage = t(
          "سرویس پس‌زمینه تغییر حالت strictUnlisted را اعمال نکرد (وضعیت فعلی: \(status.strictUnlisted ? "روشن" : "خاموش")).",
          "The background service did not apply the strictUnlisted change (still \(status.strictUnlisted ? "ON" : "OFF")).")
      }
      if isArmed {
        updateBrowserRefreshNoticeIfNeeded()
        evaluateDNSPoisoningNotice(fromStatus: status)
      } else {
        evaluateDNSPoisoningNotice(fromStatus: nil)
      }
    } catch let err as DaemonError {
      if err.isOffline { daemonReachable = false }
      guard seq == strictUnlistedRequestSeq else { return }
      let honestValue = (daemonReachable && (daemonStatus.enabled || daemonStatus.state == .armed))
        ? daemonStatus.strictUnlisted
        : previousValue
      if settings.strictUnlisted != honestValue {
        settings.strictUnlisted = honestValue
        saveSettings()
      }
      statusBannerMessage = t(
        "خطا در به‌روزرسانی strictUnlisted روی سرویس پس‌زمینه: \(err.localizedMessage(fa: fa))",
        "Failed to update strictUnlisted on the background service: \(err.localizedMessage(fa: fa))")
      evaluateDNSPoisoningNotice(fromStatus: nil)
    } catch {
      guard seq == strictUnlistedRequestSeq else { return }
      let honestValue = (daemonReachable && (daemonStatus.enabled || daemonStatus.state == .armed))
        ? daemonStatus.strictUnlisted
        : previousValue
      if settings.strictUnlisted != honestValue {
        settings.strictUnlisted = honestValue
        saveSettings()
      }
      statusBannerMessage = t(
        "خطا در به‌روزرسانی strictUnlisted روی سرویس پس‌زمینه: \(error.localizedDescription)",
        "Failed to update strictUnlisted on the background service: \(error.localizedDescription)")
      evaluateDNSPoisoningNotice(fromStatus: nil)
    }
  }

  func setHideDock(_ hide: Bool) {
    hiddenDock = hide
    UserDefaults.standard.set(hide, forKey: "hideDock")
    // Under hiddenDock, show the Dock icon only while the Main Window is open.
    let targetPolicy: NSApplication.ActivationPolicy = (hide && !mainWindowOpen) ? .accessory : .regular
    if NSApp.activationPolicy() != targetPolicy {
      NSApp.setActivationPolicy(targetPolicy)
    }
    onMenuChange?()
  }

  func setStrictKillSwitch(_ value: Bool) {
    settings.strictKillSwitch = value
    saveSettings()
    Task { await applyRulesIfArmed() }
    onMenuChange?()
  }

  func setKeepDaemonOnQuit(_ value: Bool) {
    settings.keepDaemonOnQuit = value
    saveSettings()
  }

  func setCustomProxyPort(_ port: Int?) {
    if let port, !(1...65535).contains(port) {
      return
    }
    settings.customProxyPort = port
    saveSettings()
    Task { await applyRulesIfArmed() }
  }

  func setCustomDoHURL(_ url: String?) {
    let trimmed = url?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    if trimmed.isEmpty {
      settings.customDoHURL = nil
    } else if trimmed.lowercased().hasPrefix("https://") {
      settings.customDoHURL = trimmed
    } else {
      return
    }
    saveSettings()
    Task { await applyRulesIfArmed() }
  }

  func setCustomDoTHost(_ host: String?) {
    let trimmed = host?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    settings.customDoTHost = trimmed.isEmpty ? nil : trimmed
    saveSettings()
    Task { await applyRulesIfArmed() }
  }

  func setCustomDoHBootstrapIP(_ ip: String?) {
    let trimmed = ip?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    settings.customDoHBootstrapIP = trimmed.isEmpty ? nil : trimmed
    saveSettings()
    Task { await applyRulesIfArmed() }
  }

  func rescanVPNBypassDomains() async {
    let prevDomains = discoveredVPNBypassDomains
    let prevScanOK = lastVPNBypassScanOK
    let wasCompleted = hasCompletedVPNBypassScan
    let result = await Task.detached(priority: .utility) {
      VPNConfigDiscovery.discoverDomainsWithStatus()
    }.value
    self.discoveredVPNBypassDomains = result.domains
    self.lastVPNBypassScanOK = result.scanOK
    self.hasCompletedVPNBypassScan = true
    if daemonReachable && (!wasCompleted || result.domains != prevDomains || result.scanOK != prevScanOK) {
      await pushVPNBypassDiscoveryToDaemon()
    }
  }

  /// Pushes user-managed `vpnBypassDomains` separately from `discoveredVPNBypassDomains` +
  /// `vpnBypassScanOK` whenever the daemon is reachable (including standby/fail-closed)
  /// so the root daemon seeds and validates its `root:wheel 0600` cache without wiping it
  /// on permission errors.
  private func pushVPNBypassDiscoveryToDaemon() async {
    guard daemonReachable else { return }
    if isArmed {
      await applyRulesIfArmed()
      return
    }
    let validatedRules = RuleGraphValidator.validate(activeProfile.rules).rules
    do {
      let status = try await daemonClient.applyRules(
        rules: validatedRules,
        blockDoH: settings.blockDoH,
        strictKillSwitch: settings.strictKillSwitch,
        customProxyPort: settings.customProxyPort,
        customDoHURL: settings.customDoHURL,
        customDoTHost: settings.customDoTHost,
        customDoHBootstrapIP: settings.customDoHBootstrapIP,
        vpnBypassDomains: userVPNBypassDomains,
        vpnBypassScanOK: wireVPNBypassScanOK,
        discoveredVPNBypassDomains: wireDiscoveredVPNBypassDomains,
        excludedApps: activeProfile.excludedApps
      )
      self.daemonStatus = status
      self.daemonReachable = true
      self.daemonErrorMessage = status.lastError
      onMenuChange?()
    } catch let err as DaemonError {
      if err.isOffline { daemonReachable = false }
    } catch {
      // Best-effort cache seed when in standby.
    }
  }

  @discardableResult
  func addVPNBypassDomain(_ raw: String) -> Bool {
    guard let normalized = VPNConfigDiscovery.normalizeAcceptedDomain(raw) else {
      let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
      if VPNConfigDiscovery.isDeniedCDN(trimmed) {
        vpnBypassError = t(
          "دامنه‌های CDN عمومی (مثل cloudflare.com یا google.com) نمی‌توانند برای معافیت VPN ثبت شوند.",
          "Shared CDN domains (such as cloudflare.com or google.com) cannot be added to VPN bypass."
        )
      } else {
        vpnBypassError = t(
          "نام دامنه معتبر نیست (مثال: vpn.example.com).",
          "Invalid FQDN (example: vpn.example.com)."
        )
      }
      return false
    }
    vpnBypassError = nil
    if !settings.vpnBypassDomains.contains(normalized) {
      settings.vpnBypassDomains.append(normalized)
      settings.vpnBypassDomains.sort()
      saveSettings()
      Task { await applyRulesIfArmed() }
    }
    return true
  }

  func removeVPNBypassDomain(_ domain: String) {
    let lower = domain.lowercased()
    settings.vpnBypassDomains.removeAll { $0.lowercased() == lower }
    saveSettings()
    Task { await applyRulesIfArmed() }
  }

  func exemptDomainAndRetry(_ domain: String?) async {
    if let domain, !domain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
      _ = addVPNBypassDomain(domain)
    }
    await applyRulesIfArmed()
    if !isArmed {
      await enableSplitting()
    }
  }

  func pauseKillSwitch(durationSeconds: Int = 60) async {
    statusBannerMessage = nil
    do {
      let status = try await daemonClient.pauseKillSwitch(durationSeconds: durationSeconds)
      self.daemonStatus = status
      self.daemonReachable = true
      self.daemonErrorMessage = status.lastError
      onMenuChange?()
    } catch let err as DaemonError {
      if err.isOffline { daemonReachable = false }
      statusBannerMessage = err.localizedMessage(fa: fa)
    } catch {
      statusBannerMessage = error.localizedDescription
    }
  }

  func openDiagnostics() {
    selectedSection = .diagnostics
  }

  func setLaunchAtLogin(_ enabled: Bool) {
    settings.launchAtLogin = enabled
    saveSettings()
    Task {
      do {
        try await LoginItemManager.setEnabled(enabled)
      } catch let err as LoginItemError {
        switch err {
        case .executableMissing(let path):
          statusBannerMessage = t(
            "فایل اجرایی برنامه در مسیر \(path) یافت نشد.",
            "DirectRoute app executable was not found at \(path)."
          )
        case .launchctlFailed(let detail):
          statusBannerMessage = t(
            "خطا در ثبت اجرای خودکار هنگام ورود: \(detail)",
            "Failed to update login item: \(detail)"
          )
        }
      } catch {
        statusBannerMessage = error.localizedDescription
      }
    }
  }

  func setAutoEnableOnLaunch(_ enabled: Bool) {
    settings.autoEnableOnLaunch = enabled
    saveSettings()
  }

  // MARK: - Profile Management

  func selectProfile(index: Int) {
    guard settings.profiles.indices.contains(index) else { return }
    settings.selected = index
    saveSettings()
    Task { await applyRulesIfArmed() }
  }

  func createProfile(name: String) {
    let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, settings.profiles.count < 32 else { return }
    settings.profiles.append(ProfileModel(name: trimmed, rules: []))
    settings.selected = settings.profiles.count - 1
    saveSettings()
    Task { await applyRulesIfArmed() }
  }

  func deleteSelectedProfile() {
    guard settings.profiles.count > 1 else { return }
    settings.profiles.remove(at: settings.selected)
    settings.selected = max(0, min(settings.selected, settings.profiles.count - 1))
    saveSettings()
    Task { await applyRulesIfArmed() }
  }

  // MARK: - Preset Packs

  func isPackInstalled(_ pack: PresetPack) -> Bool {
    let existing = Set(activeProfile.rules.map(\.target))
    return pack.targets.allSatisfy { existing.contains($0) }
  }

  func installPack(_ pack: PresetPack) {
    var updated = activeProfile
    let existing = Set(updated.rules.map(\.target))
    for target in pack.targets where !existing.contains(target) {
      if updated.rules.count >= AppConstants.maxRules { break }
      updated.rules.append(
        RuleDTO(target: target, action: .direct, enabled: true, group: pack.groupKey))
    }
    activeProfile = updated
    saveSettings()
    Task { await applyRulesIfArmed() }
  }

  func removePack(_ pack: PresetPack) {
    let targets = Set(pack.targets)
    var updated = activeProfile
    updated.rules.removeAll { targets.contains($0.target) && $0.group == pack.groupKey }
    activeProfile = updated
    saveSettings()
    Task { await applyRulesIfArmed() }
  }

  // MARK: - Bulk Import / Export

  func exportPlainText() -> String {
    activeProfile.rules.map { rule in
      let prefix = rule.kind == .exact ? "=" : ""
      return "\(prefix)\(rule.target)\t\(rule.action.rawValue)\t\(rule.group)"
    }.joined(separator: "\n")
  }

  func exportJSON(includePrivateMetadata: Bool = false) -> String {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    let payload = includePrivateMetadata
      ? activeProfile.rules
      : activeProfile.rules.map { $0.redactedForExport() }
    guard let data = try? encoder.encode(payload) else { return "[]" }
    return String(decoding: data, as: UTF8.self)
  }

  func importBulk(text: String, defaultGroup: String = "General") -> (added: Int, skipped: Int) {
    let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return (0, 0) }

    var updated = activeProfile
    var existing = Set(updated.rules.map(\.target))
    var added = 0
    var skipped = 0

    // Attempt JSON array of RuleDTO first
    if trimmed.hasPrefix("["), let data = trimmed.data(using: .utf8),
      let decoded = try? JSONDecoder().decode([RuleDTO].self, from: data)
    {
      var usedIDs = Set(updated.rules.map { $0.id.lowercased() })
      var idRemap: [UUID: UUID] = [:]
      var newlyAddedIndices: [Int] = []
      var droppedUnsafeSourceURLs = 0

      for item in decoded {
        guard let parsed = RuleTargetNormalizer.parse(item.target, preserveExact: item.kind == .exact),
          !existing.contains(parsed.target),
          updated.rules.count < AppConstants.maxRules
        else {
          skipped += 1
          continue
        }

        let trimmedID = item.id.trimmingCharacters(in: .whitespacesAndNewlines)
        let assignedID: String
        if trimmedID.isEmpty || usedIDs.contains(trimmedID.lowercased()) || UUID(uuidString: trimmedID) == nil {
          assignedID = UUID().uuidString
          if let oldUUID = UUID(uuidString: trimmedID), let newUUID = UUID(uuidString: assignedID) {
            idRemap[oldUUID] = newUUID
          }
        } else {
          assignedID = trimmedID
        }
        usedIDs.insert(assignedID.lowercased())

        var safeSourceURL: String? = nil
        if let rawSrc = item.sourceURL, !rawSrc.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
          if let sanitized = URLSanitizer.sanitize(rawSrc)?.sanitized,
            URLSanitizer.isSafePublicURL(sanitized)
          {
            safeSourceURL = sanitized
          } else {
            droppedUnsafeSourceURLs += 1
          }
        }

        newlyAddedIndices.append(updated.rules.count)
        updated.rules.append(
          RuleDTO(
            id: assignedID,
            target: parsed.target,
            action: item.action,
            kind: item.kind == .exact ? .exact : parsed.kind,
            enabled: item.enabled,
            group: item.group,
            dnsMode: item.dnsMode,
            origin: item.origin,
            independentlyPinned: item.independentlyPinned,
            parentRuleIDs: item.parentRuleIDs,
            sourceURL: safeSourceURL,
            dismissedDependencies: item.dismissedDependencies,
            dependencyMetadata: item.dependencyMetadata))
        existing.insert(parsed.target)
        added += 1
      }

      if !idRemap.isEmpty {
        for idx in newlyAddedIndices {
          updated.rules[idx].parentRuleIDs = updated.rules[idx].parentRuleIDs.map { idRemap[$0] ?? $0 }
        }
      }

      updated.rules = RuleGraphValidator.validate(updated.rules).rules
      activeProfile = updated
      saveSettings()
      if droppedUnsafeSourceURLs > 0 {
        statusBannerMessage = t(
          "هشدار: \(droppedUnsafeSourceURLs) نشانی sourceURL نامعتبر یا محلی هنگام درون‌ریزی حذف شد.",
          "Warning: \(droppedUnsafeSourceURLs) disallowed/local sourceURL value(s) were stripped during import.")
      }
      Task { await applyRulesIfArmed() }
      return (added, skipped)
    }

    // Parse line-based text (supports TSV target<tab>action<tab>group or plain domain list)
    let lines = trimmed.components(separatedBy: .newlines)
    for rawLine in lines {
      let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
      if line.isEmpty || line.hasPrefix("#") { continue }
      let parts = line.components(separatedBy: CharacterSet(charactersIn: "\t,;"))
        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        .filter { !$0.isEmpty }
      guard let first = parts.first, let parsed = RuleTargetNormalizer.parse(first) else {
        skipped += 1
        continue
      }
      guard !existing.contains(parsed.target), updated.rules.count < AppConstants.maxRules else {
        skipped += 1
        continue
      }
      var action: RuleAction = .direct
      if parts.count >= 2, let parsedAction = RuleAction(rawValue: parts[1].lowercased()) {
        action = parsedAction
      }
      let group = parts.count >= 3 ? parts[2] : defaultGroup
      updated.rules.append(
        RuleDTO(
          target: parsed.target,
          action: action,
          kind: parsed.kind,
          enabled: true,
          group: group))
      existing.insert(parsed.target)
      added += 1
    }

    activeProfile = updated
    saveSettings()
    Task { await applyRulesIfArmed() }
    return (added, skipped)
  }

  // MARK: - Verification Helper

  func runLeakVerification(autoAddCanary: Bool = false) {
    if autoAddCanary, let host = URL(string: settings.directCanaryURL)?.host?.lowercased() {
      _ = addQuickRule(rawInput: host, action: .direct, group: "Verification")
    }
    Task {
      if autoAddCanary && isArmed {
        try? await Task.sleep(nanoseconds: 350_000_000)
      }
      await verifier.runVerification(
        rules: activeProfile.rules,
        directCanaryURLString: settings.directCanaryURL,
        vpnCanaryURLString: settings.vpnCanaryURL,
        vpnHasIPv6: effectiveVPN.hasIPv6,
        daemonArmed: isArmed,
        fa: fa
      )
    }
  }

  // MARK: - Diagnostics & Uninstall

  func fetchLogs(limit: Int = 200) async {
    guard !logsLoading else { return }
    logsLoading = true
    logsError = nil
    defer { logsLoading = false }

    do {
      let res = try await daemonClient.getLogs(limit: limit)
      self.logs = res.entries
      evaluateDNSPoisoningNotice(fromStatus: daemonStatus, fromLogEntries: res.entries)
    } catch let err as DaemonError {
      self.logsError = err.localizedMessage(fa: fa)
    } catch {
      self.logsError = error.localizedDescription
    }
  }

  func performUninstall(removeUserData: Bool) async {
    guard !busy else { return }
    busy = true
    uninstalledNotice = nil
    defer { busy = false }

    do {
      try? await LoginItemManager.setEnabled(false)
      let res = try await daemonClient.selfUninstall(removeUserData: removeUserData)
      if removeUserData {
        try? fm.removeItem(at: appSupportDir)
      }
      self.daemonReachable = false
      self.daemonStatus = DaemonStatus()
      self.uninstalledNotice =
        res.message
        ?? t(
          "سرویس DirectRoute با موفقیت حذف و تنظیمات شبکه بازگردانی شد.",
          "DirectRoute background service was removed and network settings were restored.")
      onMenuChange?()
    } catch let err as DaemonError {
      self.uninstalledNotice = err.localizedMessage(fa: fa)
    } catch {
      self.uninstalledNotice = error.localizedDescription
    }
  }

  // MARK: - Browser & ISP DNS Advisories

  func dismissDNSPoisoningNotice() {
    if let key = lastMatchedDNSWarningKey {
      dismissedDNSWarningKeys.insert(key)
    }
    dnsPoisoningNotice = nil
  }

  private func updateBrowserRefreshNoticeIfNeeded() {
    guard isArmed, Self.hasOpenBrowser() else { return }
    browserRefreshNotice = t(
      "مرورگر شما باز است: اگر تب‌های باز قبلی به دلیل اتصال‌های فعال HTTP/2 هنوز روی VPN مانده‌اند، صفحه را رفرش (Refresh) کنید.",
      "A browser is open: if an existing tab stays on VPN due to HTTP/2 connection pooling, refresh the tab."
    )
  }

  private func evaluateDNSPoisoningNotice(
    fromStatus status: DaemonStatus?,
    fromLogEntries entries: [DaemonLogEntry]? = nil
  ) {
    if let banner = statusBannerMessage, Self.isDNSPoisoningMessage(banner) {
      let key = "banner|\(banner)"
      if !dismissedDNSWarningKeys.contains(key) {
        lastMatchedDNSWarningKey = key
        lastDNSWarningRawMessage = banner
        dnsPoisoningNotice = localizedDNSPoisoningMessage(from: banner)
        return
      }
    }

    if let err = daemonErrorMessage, Self.isDNSPoisoningMessage(err) {
      let key = "lastError|\(err)"
      if !dismissedDNSWarningKeys.contains(key) {
        lastMatchedDNSWarningKey = key
        lastDNSWarningRawMessage = err
        dnsPoisoningNotice = localizedDNSPoisoningMessage(from: err)
        return
      }
    }

    if let notice = status?.dnsPoisonNotice, !notice.isEmpty {
      let domain = status?.poisonedDomains?.last
      let raw = domain.map { "domain \($0) \(notice)" } ?? notice
      let key = "status|\(domain ?? "")|\(notice)"
      if !dismissedDNSWarningKeys.contains(key) {
        lastMatchedDNSWarningKey = key
        lastDNSWarningRawMessage = raw
        dnsPoisoningNotice = localizedDNSPoisoningMessage(from: raw)
      }
      return
    }

    if let entries {
      for entry in entries.reversed() {
        let isDNSOrWarning =
          entry.component.lowercased() == "dns"
          || entry.level.uppercased() == "WARN"
          || entry.level.uppercased() == "ERROR"
        guard isDNSOrWarning, Self.isDNSPoisoningMessage(entry.message) else { continue }
        let key = "log|\(entry.timestamp)|\(entry.message)"
        if !dismissedDNSWarningKeys.contains(key) {
          lastMatchedDNSWarningKey = key
          lastDNSWarningRawMessage = entry.message
          dnsPoisoningNotice = localizedDNSPoisoningMessage(from: entry.message)
        }
        return
      }
    }
  }

  private func localizedDNSPoisoningMessage(from rawMessage: String) -> String {
    if let domain = Self.extractPoisonedDomain(from: rawMessage) {
      return t(
        "دامنه «\(domain)» توسط DNS اینترنت اصلی (ISP) مسموم یا مسدود شده است. مسیر مستقیم خام نمی‌تواند سایت‌های فیلترشده توسط ISP (مانند YouTube) را باز کند؛ برای دسترسی با VPN آن را از فهرست مستقیم حذف یا روی «فقط از VPN» بگذارید.",
        "ISP DNS poisoning/sinkhole detected for \"\(domain)\". Raw Direct bypass cannot unblock ISP-filtered sites (such as YouTube); remove it from Direct or set it to Force VPN."
      )
    }
    return t(
      "مسمومیت یا مسدودسازی DNS توسط اینترنت اصلی (ISP) شناسایی شد. مسیر مستقیم خام نمی‌تواند سایت‌های فیلترشده توسط ISP (مانند YouTube) را باز کند؛ برای دسترسی با VPN آن دامنه را از فهرست مستقیم حذف یا روی «فقط از VPN» بگذارید.",
      "ISP DNS poisoning/sinkhole detected. Raw Direct bypass cannot unblock ISP-filtered sites (such as YouTube); remove filtered domains from Direct or set them to Force VPN."
    )
  }

  static func isDNSPoisoningMessage(_ message: String) -> Bool {
    let lower = message.lowercased()
    if lower.contains("sinkhole")
      || lower.contains("poison")
      || lower.contains("errdnssinkholed")
      || lower.contains("blocked by isp")
      || lower.contains("10.10.34.")
    {
      return true
    }
    return lower.contains("dns")
      && (lower.contains("hijack") || lower.contains("spoof") || lower.contains("filtered"))
  }

  static func extractPoisonedDomain(from message: String) -> String? {
    let tokens = message.split(whereSeparator: { $0.isWhitespace })
    guard let idx = tokens.firstIndex(where: { $0.lowercased() == "domain" }),
      tokens.indices.contains(idx + 1)
    else { return nil }
    let candidate = String(tokens[idx + 1])
      .trimmingCharacters(in: CharacterSet(charactersIn: ".,:;\"'()[]"))
    return candidate.contains(".") ? candidate : nil
  }

  static func canonicalizeBundlePathForMatch(_ rawPath: String) -> String {
    let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return "" }
    var buf = [CChar](repeating: 0, count: Int(PATH_MAX))
    var path: String
    if let resolvedPtr = realpath(trimmed, &buf) {
      path = String(cString: resolvedPtr)
    } else {
      path = URL(fileURLWithPath: trimmed).standardizedFileURL.path
    }
    while path.count > 1 && path.hasSuffix("/") {
      path.removeLast()
    }
    return path.lowercased()
  }

  static func matchesEnabledExcludedApp(bundlePath: String, excludedApps: [ExcludedAppDTO]) -> Bool {
    guard excludedApps.contains(where: \.enabled) else { return false }
    let candidate = canonicalizeBundlePathForMatch(bundlePath)
    guard !candidate.isEmpty else { return false }
    for entry in excludedApps where entry.enabled {
      let entryPath = canonicalizeBundlePathForMatch(entry.bundlePath)
      guard !entryPath.isEmpty else { continue }
      if candidate == entryPath {
        return true
      }
      if entry.includeSubprocesses && candidate.hasPrefix(entryPath + "/") {
        return true
      }
    }
    return false
  }

  static func hasOpenBrowser() -> Bool {
    let knownBundleIDs: Set<String> = [
      "com.apple.safari",
      "com.google.chrome",
      "com.google.chrome.canary",
      "org.chromium.chromium",
      "com.brave.browser",
      "org.mozilla.firefox",
      "org.mozilla.firefoxdeveloperedition",
      "com.microsoft.edgemac",
      "company.thebrowser.browser",
      "com.operasoftware.opera",
      "com.vivaldi.vivaldi",
    ]
    let knownNames: Set<String> = [
      "safari", "google chrome", "chrome", "brave browser", "brave",
      "firefox", "microsoft edge", "arc", "opera", "vivaldi", "chromium",
    ]
    return NSWorkspace.shared.runningApplications.contains { app in
      if let bundle = app.bundleIdentifier?.lowercased(), knownBundleIDs.contains(bundle) {
        return true
      }
      if let name = app.localizedName?.lowercased(), knownNames.contains(name) {
        return true
      }
      return false
    }
  }
}
