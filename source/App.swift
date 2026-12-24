import AppKit
import Darwin
import SwiftUI

private let focusNotificationName = Notification.Name("co.directroute.v3.focusMainWindow")

// MARK: - KeyableMenubarPanel (macOS 12–26, borderless non-activating NSPanel)

final class KeyableMenubarPanel: NSPanel {
  var onCancel: (() -> Void)?

  init(contentRect: NSRect) {
    super.init(
      contentRect: contentRect,
      styleMask: [.borderless, .nonactivatingPanel],
      backing: .buffered,
      defer: false
    )
    self.isFloatingPanel = true
    self.becomesKeyOnlyIfNeeded = false
    self.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]
    self.level = .popUpMenu
    self.isReleasedWhenClosed = false
    self.isOpaque = false
    self.backgroundColor = .clear
    self.hasShadow = true
    self.hidesOnDeactivate = false
  }

  override var canBecomeKey: Bool { true }
  override var canBecomeMain: Bool { false }

  override func cancelOperation(_ sender: Any?) {
    onCancel?()
  }

  override func performKeyEquivalent(with event: NSEvent) -> Bool {
    let flags = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
    guard flags.contains(.command),
      !flags.contains(.control),
      !flags.contains(.option),
      let chars = event.charactersIgnoringModifiers?.lowercased()
    else {
      return super.performKeyEquivalent(with: event)
    }

    let isShift = flags.contains(.shift)
    let action: Selector?
    switch (chars, isShift) {
    case ("a", false): action = #selector(NSText.selectAll(_:))
    case ("c", false): action = #selector(NSText.copy(_:))
    case ("v", false): action = #selector(NSText.paste(_:))
    case ("x", false): action = #selector(NSText.cut(_:))
    case ("z", false): action = Selector(("undo:"))
    case ("z", true): action = Selector(("redo:"))
    default: action = nil
    }

    if let action, NSApp.sendAction(action, to: nil, from: self) {
      return true
    }
    return super.performKeyEquivalent(with: event)
  }
}

// MARK: - Single-Instance File Lock

final class SingleInstanceLock {
  private var fd: Int32 = -1

  func acquire() -> Bool {
    let fm = FileManager.default
    let dir = fm.homeDirectoryForCurrentUser
      .appendingPathComponent("Library/Application Support/DirectRoute3", isDirectory: true)
    try? fm.createDirectory(
      at: dir,
      withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700]
    )
    let lockPath = dir.appendingPathComponent("ui.lock").path
    let handle = Darwin.open(lockPath, O_CREAT | O_RDWR, 0o600)
    guard handle >= 0 else {
      return true
    }
    if flock(handle, LOCK_EX | LOCK_NB) != 0 {
      let err = errno
      Darwin.close(handle)
      if err == EWOULDBLOCK {
        return false
      }
      return true
    }
    self.fd = handle
    return true
  }

  deinit {
    if fd >= 0 {
      _ = flock(fd, LOCK_UN)
      Darwin.close(fd)
    }
  }
}

// MARK: - AppDelegate

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
  private enum StatusGlyph: Equatable {
    case armed
    case standby
    case transitioning
    case error
  }

  private static func templateSymbol(_ name: String) -> NSImage? {
    let img = NSImage(systemSymbolName: name, accessibilityDescription: "DirectRoute")
    img?.isTemplate = true
    return img
  }

  private static let armedImage = templateSymbol("arrow.triangle.branch")
  private static let transitioningImage = templateSymbol("arrow.triangle.2.circlepath")
  private static let errorImage = templateSymbol("exclamationmark.triangle")

  private var store: Store!
  private var statusItem: NSStatusItem!
  private var panel: KeyableMenubarPanel!
  private var panelHostController: NSHostingController<PopoverView>?
  private var window: NSWindow!
  private var globalClickMonitor: Any?
  private var spaceObserver: NSObjectProtocol?
  private var focusObserver: NSObjectProtocol?
  private var panelFrameObserver: NSObjectProtocol?
  private var isTerminating = false
  private var lastGlyph: StatusGlyph?
  private var lastPanelAnchorRect: NSRect?
  private var isDockTransitioning = false

  func applicationDidFinishLaunching(_ notification: Notification) {
    store = Store()
    buildMainMenu()

    // Configure Menu Bar Panel (kept mounted; never nil out contentViewController)
    let p = KeyableMenubarPanel(contentRect: NSRect(x: 0, y: 0, width: 356, height: 340))
    p.onCancel = { [weak self] in
      self?.hidePanel()
    }
    self.panel = p
    mountPanelContent()

    // Configure NSStatusItem with left-click panel toggle and right-click context menu
    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    if let button = item.button {
      button.target = self
      button.action = #selector(statusItemClicked(_:))
      button.sendAction(on: [.leftMouseUp, .rightMouseUp])
      button.image = Self.armedImage
    }
    self.statusItem = item

    // Configure Main Window (kept mounted; autosaved frame; never nil out contentViewController)
    let win = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: 900, height: 640),
      styleMask: [.titled, .closable, .miniaturizable, .resizable],
      backing: .buffered,
      defer: false
    )
    win.title = "DirectRoute"
    win.minSize = NSSize(width: 840, height: 580)
    win.isReleasedWhenClosed = false
    win.delegate = self
    win.contentViewController = NSHostingController(rootView: MainWindowView(store: store))
    if !win.setFrameAutosaveName("DirectRouteMainWindow") {
      win.setContentSize(NSSize(width: 900, height: 640))
      win.center()
    } else if win.frame.width < 840 || win.frame.height < 580 {
      win.setContentSize(NSSize(width: 900, height: 640))
      win.center()
    }
    self.window = win

    store.onMenuChange = { [weak self] in
      self?.updateStatusIcon()
    }

    focusObserver = DistributedNotificationCenter.default().addObserver(
      forName: focusNotificationName,
      object: nil,
      queue: .main
    ) { [weak self] _ in
      Task { @MainActor [weak self] in
        self?.showMainWindow()
      }
    }

    store.setHideDock(store.hiddenDock)
    updateStatusIcon()

    if !CommandLine.arguments.contains("--launched-at-login") {
      showMainWindow()
    }
  }

  deinit {
    if let monitor = globalClickMonitor {
      NSEvent.removeMonitor(monitor)
    }
    if let obs = spaceObserver {
      NSWorkspace.shared.notificationCenter.removeObserver(obs)
    }
    if let obs = focusObserver {
      DistributedNotificationCenter.default().removeObserver(obs)
    }
    if let obs = panelFrameObserver {
      NotificationCenter.default.removeObserver(obs)
    }
  }

  // MARK: - Programmatic Main Menu (Cmd+Q/H/W/M/A/C/V/X/Z/Shift+Z)

  private func buildMainMenu() {
    let mainMenu = NSMenu()

    // App Menu
    let appMenuItem = NSMenuItem()
    let appMenu = NSMenu()
    appMenu.addItem(
      withTitle: "Hide DirectRoute",
      action: #selector(NSApplication.hide(_:)),
      keyEquivalent: "h"
    )
    appMenu.addItem(.separator())
    appMenu.addItem(
      withTitle: "Quit DirectRoute",
      action: #selector(NSApplication.terminate(_:)),
      keyEquivalent: "q"
    )
    appMenuItem.submenu = appMenu
    mainMenu.addItem(appMenuItem)

    // Edit Menu
    let editMenuItem = NSMenuItem()
    let editMenu = NSMenu(title: "Edit")
    editMenu.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
    let redoItem = NSMenuItem(title: "Redo", action: Selector(("redo:")), keyEquivalent: "Z")
    redoItem.keyEquivalentModifierMask = [.command, .shift]
    editMenu.addItem(redoItem)
    editMenu.addItem(.separator())
    editMenu.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
    editMenu.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
    editMenu.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
    editMenu.addItem(
      withTitle: "Select All",
      action: #selector(NSText.selectAll(_:)),
      keyEquivalent: "a"
    )
    editMenuItem.submenu = editMenu
    mainMenu.addItem(editMenuItem)

    // Window Menu
    let windowMenuItem = NSMenuItem()
    let windowMenu = NSMenu(title: "Window")
    windowMenu.addItem(
      withTitle: "Close",
      action: #selector(NSWindow.performClose(_:)),
      keyEquivalent: "w"
    )
    windowMenu.addItem(
      withTitle: "Minimize",
      action: #selector(NSWindow.performMiniaturize(_:)),
      keyEquivalent: "m"
    )
    windowMenuItem.submenu = windowMenu
    mainMenu.addItem(windowMenuItem)

    NSApp.mainMenu = mainMenu
    NSApp.windowsMenu = windowMenu
  }

  // MARK: - Status Item Icon & Right-Click Context Menu

  private func currentGlyph() -> StatusGlyph {
    guard let store else { return .standby }
    if !store.daemonReachable {
      return .standby
    }
    if store.daemonStatus.state == .error || store.daemonStatus.vpnDegraded {
      return .error
    }
    if store.isTransitioningOrRetrying {
      return .transitioning
    }
    if store.isArmed {
      return .armed
    }
    return .standby
  }

  private func updateStatusIcon() {
    guard let button = statusItem?.button else { return }
    let glyph = currentGlyph()
    if lastGlyph == glyph && button.image != nil {
      return
    }
    lastGlyph = glyph
    switch glyph {
    case .armed:
      button.image = Self.armedImage
      button.appearsDisabled = false
    case .standby:
      button.image = Self.armedImage
      button.appearsDisabled = true
    case .transitioning:
      button.image = Self.transitioningImage
      button.appearsDisabled = false
    case .error:
      button.image = Self.errorImage
      button.appearsDisabled = false
    }
  }

  @objc private func statusItemClicked(_ sender: AnyObject?) {
    if let event = NSApp.currentEvent, event.type == .rightMouseUp {
      showContextMenu()
      return
    }
    togglePanel(sender)
  }

  private func showContextMenu() {
    hidePanel()
    guard let button = statusItem?.button else { return }

    let menu = NSMenu()
    let toggleTitle = store.isArmed
      ? store.t("خاموش کردن DirectRoute", "Disable DirectRoute")
      : store.t("روشن کردن DirectRoute", "Enable DirectRoute")
    let toggleItem = NSMenuItem(
      title: toggleTitle,
      action: #selector(menuToggleArmed(_:)),
      keyEquivalent: ""
    )
    toggleItem.target = self
    toggleItem.isEnabled = store.daemonReachable && !store.busy
    menu.addItem(toggleItem)

    if store.isStrictKillSwitchActive {
      let disarmItem = NSMenuItem(
        title: store.t("غیرفعال‌سازی اضطراری (Disarm)", "Emergency Disarm"),
        action: #selector(menuEmergencyDisarm(_:)),
        keyEquivalent: ""
      )
      disarmItem.target = self
      menu.addItem(disarmItem)
    }

    menu.addItem(.separator())

    let openItem = NSMenuItem(
      title: store.t("باز کردن DirectRoute", "Open DirectRoute"),
      action: #selector(menuOpenMainWindow(_:)),
      keyEquivalent: ""
    )
    openItem.target = self
    menu.addItem(openItem)

    let quitItem = NSMenuItem(
      title: store.t("خروج", "Quit"),
      action: #selector(menuQuitApp(_:)),
      keyEquivalent: "q"
    )
    quitItem.target = self
    menu.addItem(quitItem)

    statusItem.menu = menu
    button.performClick(nil)
    statusItem.menu = nil
  }

  @objc private func menuToggleArmed(_ sender: Any?) {
    store.toggleMaster()
  }

  @objc private func menuEmergencyDisarm(_ sender: Any?) {
    Task { @MainActor in
      await store.emergencyDisarm()
    }
  }

  @objc private func menuOpenMainWindow(_ sender: Any?) {
    showMainWindow()
  }

  @objc private func menuQuitApp(_ sender: Any?) {
    NSApp.terminate(nil)
  }

  // MARK: - KeyableMenubarPanel Lifecycle & Anchored Positioning

  private func mountPanelContent() {
    let root = PopoverView(
      store: store,
      onOpenMainWindow: { [weak self] in
        self?.hidePanel()
        self?.showMainWindow()
      },
      onQuitApp: {
        NSApp.terminate(nil)
      },
      onEmergencyDisarm: { [weak self] in
        guard let self else { return }
        Task { @MainActor in
          await self.store.emergencyDisarm()
        }
      },
      onContentHeightChange: { [weak self] in
        self?.repositionPanelPinningTop()
      }
    )
    let controller = NSHostingController(rootView: root)
    self.panelHostController = controller
    panel.contentViewController = controller
    panel.contentView?.postsFrameChangedNotifications = true
    panelFrameObserver = NotificationCenter.default.addObserver(
      forName: NSView.frameDidChangeNotification,
      object: panel.contentView,
      queue: .main
    ) { [weak self] _ in
      Task { @MainActor [weak self] in
        self?.repositionPanelPinningTop()
      }
    }
  }

  @objc private func togglePanel(_ sender: AnyObject?) {
    if panel.isVisible {
      hidePanel()
    } else {
      showPanel()
    }
  }

  private func showPanel() {
    guard let button = statusItem?.button,
      let buttonWindow = button.window
    else { return }

    let buttonRectInScreen = buttonWindow.convertToScreen(button.convert(button.bounds, to: nil))
    self.lastPanelAnchorRect = buttonRectInScreen

    store.setPopoverOpen(true)
    positionPanel(below: buttonRectInScreen)
    panel.orderFrontRegardless()
    panel.makeKey()
    installDismissMonitors()
  }

  private func hidePanel() {
    guard panel.isVisible else { return }
    removeDismissMonitors()
    panel.orderOut(nil)
    store.setPopoverOpen(false)
  }

  private func repositionPanelPinningTop() {
    guard panel.isVisible, let anchor = lastPanelAnchorRect else { return }
    positionPanel(below: anchor)
  }

  private func positionPanel(below buttonScreenRect: NSRect) {
    panel.contentView?.layoutSubtreeIfNeeded()
    let fitting = panelHostController?.view.fittingSize ?? NSSize(width: 356, height: 340)
    let targetWidth = max(340, min(fitting.width, 400))
    let targetHeight = max(200, min(fitting.height, 700))

    let activeScreen = NSScreen.screens.first {
      $0.frame.intersects(buttonScreenRect)
    } ?? NSScreen.main ?? NSScreen.screens.first

    var originX = buttonScreenRect.midX - (targetWidth / 2.0)
    let topY = buttonScreenRect.minY - 6.0
    var originY = topY - targetHeight

    if let visible = activeScreen?.visibleFrame {
      let minX = visible.minX + 8.0
      let maxX = visible.maxX - targetWidth - 8.0
      originX = min(max(originX, minX), max(minX, maxX))
      if originY < visible.minY + 8.0 {
        originY = visible.minY + 8.0
      }
    }

    let newFrame = NSRect(x: round(originX), y: round(originY), width: round(targetWidth), height: round(targetHeight))
    if panel.frame != newFrame {
      panel.setFrame(newFrame, display: true)
    }
  }

  private func installDismissMonitors() {
    removeDismissMonitors()
    globalClickMonitor = NSEvent.addGlobalMonitorForEvents(
      matching: [.leftMouseDown, .rightMouseDown]
    ) { [weak self] _ in
      Task { @MainActor [weak self] in
        guard let self, self.panel.isVisible else { return }
        let clickLocation = NSEvent.mouseLocation
        if self.panel.frame.contains(clickLocation) {
          return
        }
        if let button = self.statusItem?.button,
          let btnWin = button.window
        {
          let btnRect = btnWin.convertToScreen(button.convert(button.bounds, to: nil))
          if btnRect.contains(clickLocation) {
            return
          }
        }
        self.hidePanel()
      }
    }

    spaceObserver = NSWorkspace.shared.notificationCenter.addObserver(
      forName: NSWorkspace.activeSpaceDidChangeNotification,
      object: nil,
      queue: .main
    ) { [weak self] _ in
      Task { @MainActor [weak self] in
        self?.hidePanel()
      }
    }
  }

  private func removeDismissMonitors() {
    if let monitor = globalClickMonitor {
      NSEvent.removeMonitor(monitor)
      globalClickMonitor = nil
    }
    if let obs = spaceObserver {
      NSWorkspace.shared.notificationCenter.removeObserver(obs)
      spaceObserver = nil
    }
  }

  // MARK: - Main Window Lifecycle & Dock Policy

  func showMainWindow() {
    hidePanel()
    store.setWindowOpen(true)

    let presentWindow: @MainActor () -> Void = { [weak self] in
      guard let self else { return }
      if self.window.isMiniaturized {
        self.window.deminiaturize(nil)
      }
      self.window.makeKeyAndOrderFront(nil)
      NSApp.activate(ignoringOtherApps: true)
    }

    if store.hiddenDock && NSApp.activationPolicy() != .regular {
      isDockTransitioning = true
      NSApp.setActivationPolicy(.regular)
      DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) { [weak self] in
        Task { @MainActor [weak self] in
          self?.isDockTransitioning = false
          presentWindow()
        }
      }
    } else if !isDockTransitioning {
      presentWindow()
    }
  }

  func windowWillClose(_ notification: Notification) {
    guard let closing = notification.object as? NSWindow, closing === window else { return }
    // Keep contentViewController mounted; only mark closed and adjust Dock policy.
    store.setWindowOpen(false)
    if store.hiddenDock && NSApp.activationPolicy() != .accessory {
      NSApp.setActivationPolicy(.accessory)
    }
  }

  func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    false
  }

  func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
    showMainWindow()
    return true
  }

  func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    guard let store else {
      return .terminateNow
    }
    if store.settings.keepDaemonOnQuit {
      return .terminateNow
    }
    guard !isTerminating else {
      return .terminateLater
    }
    isTerminating = true

    var replied = false
    let replyOnce: @MainActor () -> Void = {
      guard !replied else { return }
      replied = true
      NSApp.reply(toApplicationShouldTerminate: true)
    }

    // Hard safety cap so quit never hangs even if the daemon is unresponsive.
    DispatchQueue.main.asyncAfter(deadline: .now() + 5.5) {
      Task { @MainActor in
        replyOnce()
      }
    }

    // Unconditionally send direct 5.0s IPC disable regardless of cached store.isArmed.
    Task { @MainActor in
      await store.disableSplittingForQuit()
      replyOnce()
    }
    return .terminateLater
  }
}

// MARK: - Entry Point

@main
struct DirectRouteEntry {
  private static let singleInstanceLock = SingleInstanceLock()

  static func main() {
    umask(0o077)
    if !singleInstanceLock.acquire() {
      DistributedNotificationCenter.default().postNotificationName(
        focusNotificationName,
        object: nil,
        userInfo: nil,
        deliverImmediately: true
      )
      return
    }
    let app = NSApplication.shared
    let delegate = AppDelegate()
    app.delegate = delegate
    app.run()
    withExtendedLifetime(delegate) {}
  }
}
