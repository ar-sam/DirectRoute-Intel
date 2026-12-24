import AppKit
import Darwin
import Foundation
import Security

struct DiscoveredApp: Identifiable, Equatable, @unchecked Sendable {
  var id: String { canonicalPath }
  let displayName: String
  let bundleID: String
  let canonicalPath: String
  let teamID: String?
  let icon: NSImage
  let isRunning: Bool
  let isElectronOrChromium: Bool
  let usesSharedSystemDaemon: Bool
  let isHeavyBrowser: Bool
  let isBlockedSafari: Bool
  let isProtectedSystem: Bool

  static func == (lhs: DiscoveredApp, rhs: DiscoveredApp) -> Bool {
    lhs.canonicalPath == rhs.canonicalPath
      && lhs.bundleID == rhs.bundleID
      && lhs.displayName == rhs.displayName
      && lhs.teamID == rhs.teamID
      && lhs.isRunning == rhs.isRunning
      && lhs.isElectronOrChromium == rhs.isElectronOrChromium
      && lhs.usesSharedSystemDaemon == rhs.usesSharedSystemDaemon
      && lhs.isHeavyBrowser == rhs.isHeavyBrowser
      && lhs.isBlockedSafari == rhs.isBlockedSafari
      && lhs.isProtectedSystem == rhs.isProtectedSystem
  }

  var isSelectable: Bool {
    !isBlockedSafari && !isProtectedSystem
  }
}

enum AppPathValidationError: Error, Equatable, Sendable {
  case relativePath
  case tempDirectory
  case worldWritable
  case missing
  case notAnAppBundle
  case safariBlocked
  case protectedSystem
}

enum AppDiscovery {
  private static let forbiddenTempPrefixes = [
    "/tmp",
    "/var/tmp",
    "/private/tmp",
    "/private/var/tmp",
  ]

  private static let curatedSystemAppNames: Set<String> = [
    "Safari.app",
    "Mail.app",
    "App Store.app",
    "Photos.app",
    "Podcasts.app",
    "Music.app",
    "Messages.app",
    "FaceTime.app",
    "Notes.app",
    "Maps.app",
  ]

  private static let knownElectronBundleIDs: Set<String> = [
    "com.tinyspeck.slackmacgap",
    "com.hnc.discord",
    "com.microsoft.vscode",
    "com.spotify.client",
    "notion.id",
    "md.obsidian",
    "com.figma.desktop",
    "com.github.atom",
    "org.signal.signal-desktop",
    "com.todesktop.230313mzl4w4u92",  // Cursor
    "com.exafunction.windsurf",
    "com.linear",
    "com.loom.desktop",
  ]

  private static let sharedSystemDaemonBundleIDs: Set<String> = [
    "com.apple.appstore",
    "com.apple.photos",
    "com.apple.mail",
    "com.apple.podcasts",
  ]

  private static let heavyBrowserBundleIDs: Set<String> = [
    "com.google.chrome",
    "com.google.chrome.canary",
    "org.chromium.chromium",
    "com.brave.browser",
    "com.brave.browser.beta",
    "com.microsoft.edgemac",
    "company.thebrowser.browser",  // Arc
    "org.mozilla.firefox",
    "org.mozilla.firefoxdeveloperedition",
    "com.operasoftware.opera",
    "com.vivaldi.vivaldi",
  ]

  private static let protectedBundlePrefixes: [String] = [
    "co.directroute.",
    "org.amneziavpn.",
    "com.amneziavpn.",
    "net.openvpn.",
    "org.openvpn.",
    "com.wireguard.",
    "com.happ.",
    "app.happ.",
    "com.expressvpn.",
    "com.nordvpn.",
    "com.protonvpn.",
    "net.mullvad.",
    "com.surfshark.",
    "io.tailscale.",
    "com.cloudflare.1dot1dot1dot1",
  ]

  static func isForbiddenTempPath(_ path: String) -> Bool {
    let lower = path.lowercased()
    for prefix in forbiddenTempPrefixes {
      if lower == prefix || lower.hasPrefix(prefix + "/") {
        return true
      }
    }
    return false
  }

  static func isSafari(bundleID: String, path: String) -> Bool {
    let lowerID = bundleID.lowercased()
    let lowerPath = path.lowercased()
    return lowerID == "com.apple.safari"
      || lowerID.hasPrefix("com.apple.safari.")
      || lowerPath.hasSuffix("/safari.app")
      || lowerPath == "safari.app"
  }

  static func isProtectedSystemApp(bundleID: String, path: String) -> Bool {
    let lowerID = bundleID.lowercased()
    if protectedBundlePrefixes.contains(where: { lowerID.hasPrefix($0) }) {
      return true
    }
    let last = (path as NSString).lastPathComponent.lowercased()
    if last == "directroute.app"
      || last == "amneziavpn.app"
      || last == "openvpn connect.app"
      || last == "wireguard.app"
      || last == "happ.app"
    {
      return true
    }
    return false
  }

  static func canonicalizeAndValidate(url: URL) -> Result<String, AppPathValidationError> {
    canonicalizeAndValidate(path: url.path)
  }

  static func canonicalizeAndValidate(path rawPath: String) -> Result<String, AppPathValidationError> {
    let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, trimmed.hasPrefix("/") else {
      return .failure(.relativePath)
    }
    if isForbiddenTempPath(trimmed) {
      return .failure(.tempDirectory)
    }

    var buf = [CChar](repeating: 0, count: Int(PATH_MAX))
    guard let resolvedPtr = realpath(trimmed, &buf) else {
      return .failure(.missing)
    }
    let canonical = String(cString: resolvedPtr)

    if isForbiddenTempPath(canonical) {
      return .failure(.tempDirectory)
    }

    var st = stat()
    guard lstat(canonical, &st) == 0 else {
      return .failure(.missing)
    }
    if (st.st_mode & S_IWOTH) != 0 {
      return .failure(.worldWritable)
    }

    let parent = (canonical as NSString).deletingLastPathComponent
    if !parent.isEmpty && parent != "/" {
      var pst = stat()
      if lstat(parent, &pst) == 0 && (pst.st_mode & S_IWOTH) != 0 {
        return .failure(.worldWritable)
      }
    }

    guard canonical.lowercased().hasSuffix(".app") else {
      return .failure(.notAnAppBundle)
    }
    guard (st.st_mode & S_IFMT) == S_IFDIR else {
      return .failure(.notAnAppBundle)
    }

    return .success(canonical)
  }

  static func discoverApps() -> [DiscoveredApp] {
    let fm = FileManager.default
    var runningByPath = Set<String>()
    var discoveredByPath: [String: DiscoveredApp] = [:]

    // 1. Live running regular GUI apps
    for running in NSWorkspace.shared.runningApplications where running.activationPolicy == .regular {
      guard let url = running.bundleURL else { continue }
      if let app = inspectBundle(at: url, isRunning: true, allowSafari: true) {
        runningByPath.insert(app.canonicalPath)
        discoveredByPath[app.canonicalPath] = app
      }
    }

    // 2. Fast filesystem scan (no Spotlight / mdfind)
    let homeApps = fm.homeDirectoryForCurrentUser.appendingPathComponent("Applications", isDirectory: true)
    let scanRoots: [(URL, Bool)] = [
      (URL(fileURLWithPath: "/Applications", isDirectory: true), false),
      (homeApps, false),
      (URL(fileURLWithPath: "/Applications/Utilities", isDirectory: true), false),
      (URL(fileURLWithPath: "/System/Applications", isDirectory: true), true),
    ]

    for (root, isSystemCurated) in scanRoots {
      guard let entries = try? fm.contentsOfDirectory(
        at: root,
        includingPropertiesForKeys: [.isDirectoryKey],
        options: [.skipsHiddenFiles]
      ) else { continue }

      for entry in entries {
        let name = entry.lastPathComponent
        guard name.lowercased().hasSuffix(".app") else { continue }
        if isSystemCurated && !curatedSystemAppNames.contains(name) {
          continue
        }
        let running = discoveredByPath[entry.path] != nil || runningByPath.contains(entry.path)
        if let app = inspectBundle(at: entry, isRunning: running, allowSafari: true) {
          if let existing = discoveredByPath[app.canonicalPath] {
            if !existing.isRunning && app.isRunning {
              discoveredByPath[app.canonicalPath] = app
            }
          } else {
            discoveredByPath[app.canonicalPath] = app
          }
        }
      }
    }

    // Sort: Running Now first, then selectable before blocked, then alphabetical
    return discoveredByPath.values.sorted { lhs, rhs in
      if lhs.isRunning != rhs.isRunning { return lhs.isRunning && !rhs.isRunning }
      if lhs.isBlockedSafari != rhs.isBlockedSafari { return !lhs.isBlockedSafari && rhs.isBlockedSafari }
      if lhs.isProtectedSystem != rhs.isProtectedSystem { return !lhs.isProtectedSystem && rhs.isProtectedSystem }
      return lhs.displayName.localizedCaseInsensitiveCompare(rhs.displayName) == .orderedAscending
    }
  }

  static func inspectBundle(
    at url: URL,
    isRunning: Bool = false,
    allowSafari: Bool = false
  ) -> DiscoveredApp? {
    guard case .success(let canonicalPath) = canonicalizeAndValidate(url: url) else {
      return nil
    }
    let canonicalURL = URL(fileURLWithPath: canonicalPath, isDirectory: true)
    let bundle = Bundle(url: canonicalURL)
    let info = bundle?.infoDictionary ?? [:]

    let rawName: String = (info["CFBundleDisplayName"] as? String)
      ?? (info["CFBundleName"] as? String)
      ?? canonicalURL.deletingPathExtension().lastPathComponent
    let displayName = rawName.trimmingCharacters(in: CharacterSet.whitespacesAndNewlines)
    let bundleID = ((info["CFBundleIdentifier"] as? String) ?? "")
      .trimmingCharacters(in: .whitespacesAndNewlines)

    let blockedSafari = isSafari(bundleID: bundleID, path: canonicalPath)
    if blockedSafari && !allowSafari {
      return nil
    }
    let protectedSystem = isProtectedSystemApp(bundleID: bundleID, path: canonicalPath)

    let lowerID = bundleID.lowercased()
    let lowerName = displayName.lowercased()
    let isElectron = knownElectronBundleIDs.contains(lowerID)
      || hasHelperAppBundle(in: canonicalURL)
    let usesSharedDaemon = sharedSystemDaemonBundleIDs.contains(lowerID)
      || lowerName == "app store"
      || lowerName == "photos"
      || lowerName == "mail"
      || lowerName == "podcasts"
    let isBrowser = !blockedSafari && (
      heavyBrowserBundleIDs.contains(lowerID)
      || lowerName.contains("chrome")
      || lowerName.contains("brave")
      || lowerName.contains("edge")
      || lowerName == "arc"
      || lowerName.contains("firefox")
      || lowerName.contains("opera")
    )

    let icon = NSWorkspace.shared.icon(forFile: canonicalPath)
    icon.size = NSSize(width: 32, height: 32)
    let teamID = readTeamID(at: canonicalURL)

    return DiscoveredApp(
      displayName: displayName.isEmpty ? canonicalURL.deletingPathExtension().lastPathComponent : displayName,
      bundleID: bundleID,
      canonicalPath: canonicalPath,
      teamID: teamID,
      icon: icon,
      isRunning: isRunning,
      isElectronOrChromium: isElectron,
      usesSharedSystemDaemon: usesSharedDaemon,
      isHeavyBrowser: isBrowser,
      isBlockedSafari: blockedSafari,
      isProtectedSystem: protectedSystem
    )
  }

  private static func hasHelperAppBundle(in bundleURL: URL) -> Bool {
    let frameworksURL = bundleURL.appendingPathComponent("Contents/Frameworks", isDirectory: true)
    guard let entries = try? FileManager.default.contentsOfDirectory(
      atPath: frameworksURL.path
    ) else { return false }
    return entries.contains { name in
      let lower = name.lowercased()
      return lower.hasSuffix(".app") && lower.contains("helper")
    }
  }

  private static func readTeamID(at bundleURL: URL) -> String? {
    var staticCode: SecStaticCode?
    let createStatus = SecStaticCodeCreateWithPath(bundleURL as CFURL, [], &staticCode)
    guard createStatus == errSecSuccess, let code = staticCode else {
      return nil
    }
    var infoCF: CFDictionary?
    let copyStatus = SecCodeCopySigningInformation(
      code,
      SecCSFlags(rawValue: kSecCSSigningInformation),
      &infoCF
    )
    guard copyStatus == errSecSuccess, let info = infoCF as? [String: Any] else {
      return nil
    }
    if let team = info[kSecCodeInfoTeamIdentifier as String] as? String,
      !team.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    {
      return team.trimmingCharacters(in: .whitespacesAndNewlines)
    }
    return nil
  }
}
