import AppKit
import Darwin
import SwiftUI

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, NSPopoverDelegate {
  private static let cachedStatusImage: NSImage? = {
    let image = NSImage(
      systemSymbolName: "arrow.triangle.branch",
      accessibilityDescription: "DirectRoute"
    )
    image?.isTemplate = true
    return image
  }()

  private var store: Store!
  private var statusItem: NSStatusItem!
  private var popover: NSPopover!
  private var window: NSWindow!
  private var isTerminating = false
  private var lastAppearsDisabled: Bool?

  func applicationDidFinishLaunching(_ notification: Notification) {
    store = Store()

    // Configure Menu Bar Popover shell (macOS 12–26 compatible; content created lazily)
    let pop = NSPopover()
    pop.behavior = .transient
    pop.animates = true
    pop.delegate = self
    self.popover = pop

    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    if let button = item.button {
      button.target = self
      button.action = #selector(togglePopover(_:))
      button.image = Self.cachedStatusImage
    }
    self.statusItem = item

    // Configure Main Window shell (heavy SwiftUI tree created lazily and released on close)
    let win = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: 900, height: 640),
      styleMask: [.titled, .closable, .miniaturizable, .resizable],
      backing: .buffered,
      defer: true
    )
    win.title = "DirectRoute"
    win.setContentSize(NSSize(width: 900, height: 640))
    win.minSize = NSSize(width: 840, height: 580)
    win.isReleasedWhenClosed = false
    win.delegate = self
    win.center()
    self.window = win

    store.onMenuChange = { [weak self] in
      self?.updateStatusIcon()
    }
    store.setHideDock(store.hiddenDock)
    updateStatusIcon()
    if !CommandLine.arguments.contains("--launched-at-login") {
      showMainWindow()
    }
  }

  private func updateStatusIcon() {
    guard let button = statusItem?.button else { return }
    let disabled = !(store?.isArmed ?? false)
    if button.image == nil {
      button.image = Self.cachedStatusImage
    }
    if lastAppearsDisabled != disabled {
      lastAppearsDisabled = disabled
      button.appearsDisabled = disabled
    }
  }

  private func ensurePopoverContent() {
    guard popover.contentViewController == nil else { return }
    popover.contentViewController = NSHostingController(
      rootView: PopoverView(
        store: store,
        onOpenMainWindow: { [weak self] in
          self?.popover.performClose(nil)
          self?.showMainWindow()
        },
        onQuitApp: {
          NSApp.terminate(nil)
        }
      )
    )
  }

  private func ensureWindowContent() {
    guard window.contentViewController == nil else { return }
    let savedFrame = window.frame
    window.contentViewController = NSHostingController(rootView: MainWindowView(store: store))
    if savedFrame.width >= 840 && savedFrame.height >= 580 {
      window.setFrame(savedFrame, display: false)
    } else {
      window.setContentSize(NSSize(width: 900, height: 640))
      window.center()
    }
  }

  @objc private func togglePopover(_ sender: AnyObject?) {
    guard let button = statusItem.button else { return }
    if popover.isShown {
      popover.performClose(sender)
    } else {
      ensurePopoverContent()
      store.setPopoverOpen(true)
      popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
      NSApp.activate(ignoringOtherApps: true)
    }
  }

  func popoverDidClose(_ notification: Notification) {
    popover.contentViewController = nil
    store.setPopoverOpen(false)
  }

  func showMainWindow() {
    ensureWindowContent()
    store.setWindowOpen(true)
    window.makeKeyAndOrderFront(nil)
    NSApp.activate(ignoringOtherApps: true)
  }

  func windowWillClose(_ notification: Notification) {
    guard let closing = notification.object as? NSWindow, closing === window else { return }
    // Release the SwiftUI hosting tree while preserving tab/filter state in Store.
    window.contentViewController = nil
    store.setWindowOpen(false)
  }

  func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    false
  }

  func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
    showMainWindow()
    return true
  }

  func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    guard let store, store.isArmed else {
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

    DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) {
      Task { @MainActor in
        replyOnce()
      }
    }

    Task { @MainActor in
      await store.disableSplittingForQuit()
      replyOnce()
    }
    return .terminateLater
  }
}

@main
struct DirectRouteEntry {
  static func main() {
    umask(0o077)
    if CommandLine.arguments.contains("--launched-at-login") {
      let bundleID = Bundle.main.bundleIdentifier ?? "co.directroute.v3"
      let currentPID = ProcessInfo.processInfo.processIdentifier
      let alreadyRunning = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
        .contains { $0.processIdentifier != currentPID }
      if alreadyRunning {
        return
      }
    }
    let app = NSApplication.shared
    let delegate = AppDelegate()
    app.delegate = delegate
    app.run()
    withExtendedLifetime(delegate) {}
  }
}
