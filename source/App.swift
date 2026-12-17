import AppKit
import Darwin
import SwiftUI

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
  private var store: Store!
  private var statusItem: NSStatusItem!
  private var popover: NSPopover!
  private var window: NSWindow!
  private var isTerminating = false

  func applicationDidFinishLaunching(_ notification: Notification) {
    store = Store()

    // Configure Menu Bar Popover (macOS 12–26 compatible)
    let pop = NSPopover()
    pop.behavior = .transient
    pop.animates = true
    pop.contentViewController = NSHostingController(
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
    self.popover = pop

    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    if let button = item.button {
      button.target = self
      button.action = #selector(togglePopover(_:))
    }
    self.statusItem = item

    // Configure Main Window
    let win = NSWindow(
      contentViewController: NSHostingController(rootView: MainWindowView(store: store)))
    win.title = "DirectRoute"
    win.styleMask = [.titled, .closable, .miniaturizable, .resizable]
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
    let image = NSImage(
      systemSymbolName: "arrow.triangle.branch",
      accessibilityDescription: "DirectRoute"
    )
    image?.isTemplate = true
    button.image = image
    button.appearsDisabled = !(store?.isArmed ?? false)
  }

  @objc private func togglePopover(_ sender: AnyObject?) {
    guard let button = statusItem.button else { return }
    if popover.isShown {
      popover.performClose(sender)
    } else {
      Task { await store.refreshStatus() }
      popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
      NSApp.activate(ignoringOtherApps: true)
    }
  }

  func showMainWindow() {
    window.makeKeyAndOrderFront(nil)
    NSApp.activate(ignoringOtherApps: true)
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
