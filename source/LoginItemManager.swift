import Darwin
import Foundation

enum LoginItemError: Error, Sendable {
  case executableMissing(String)
  case launchctlFailed(String)
}

enum LoginItemManager {
  static let label = "co.directroute.ui"

  static var launchAgentsDirectoryURL: URL {
    FileManager.default.homeDirectoryForCurrentUser
      .appendingPathComponent("Library/LaunchAgents", isDirectory: true)
  }

  static var plistURL: URL {
    launchAgentsDirectoryURL.appendingPathComponent("\(label).plist", isDirectory: false)
  }

  static var executablePath: String {
    Bundle.main.bundlePath + "/Contents/MacOS/DirectRoute"
  }

  static func isPlistPresent() -> Bool {
    FileManager.default.fileExists(atPath: plistURL.path)
  }

  static func plistDictionary(executablePath: String = LoginItemManager.executablePath)
    -> [String: Any]
  {
    [
      "Label": label,
      "ProgramArguments": [executablePath, "--launched-at-login"],
      "RunAtLoad": true,
      "KeepAlive": false,
      "LimitLoadToSessionType": "Aqua",
      "ProcessType": "Interactive",
    ]
  }

  static func setEnabled(_ enabled: Bool) async throws {
    try await withCheckedThrowingContinuation { continuation in
      DispatchQueue.global(qos: .userInitiated).async {
        do {
          if enabled {
            try enableSync()
          } else {
            try disableSync()
          }
          continuation.resume()
        } catch {
          continuation.resume(throwing: error)
        }
      }
    }
  }

  static func syncIfNeeded(enabled: Bool) async {
    guard enabled else { return }
    let targetExec = executablePath
    guard FileManager.default.isExecutableFile(atPath: targetExec) else { return }
    if let existingData = try? Data(contentsOf: plistURL),
      let raw = try? PropertyListSerialization.propertyList(
        from: existingData, options: [], format: nil) as? [String: Any],
      let args = raw["ProgramArguments"] as? [String],
      args.first == targetExec,
      (raw["RunAtLoad"] as? Bool) == true
    {
      return
    }
    try? await setEnabled(true)
  }

  private static func enableSync() throws {
    let fm = FileManager.default
    let execPath = executablePath
    guard fm.isExecutableFile(atPath: execPath) else {
      throw LoginItemError.executableMissing(execPath)
    }

    try fm.createDirectory(
      at: launchAgentsDirectoryURL,
      withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o755]
    )

    let data = try PropertyListSerialization.data(
      fromPropertyList: plistDictionary(executablePath: execPath),
      format: .xml,
      options: 0
    )
    try data.write(to: plistURL, options: .atomic)
    try? fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: plistURL.path)

    let uid = getuid()
    let domainTarget = "gui/\(uid)"
    let serviceTarget = "\(domainTarget)/\(label)"

    _ = runLaunchctl(["bootout", serviceTarget])
    let first = runLaunchctl(["bootstrap", domainTarget, plistURL.path])
    if first.exitCode != 0 {
      // launchd teardown from bootout can take a few milliseconds on some macOS releases.
      usleep(150_000)
      let retry = runLaunchctl(["bootstrap", domainTarget, plistURL.path])
      if retry.exitCode != 0 {
        let detail = retry.stderr.isEmpty ? "exit \(retry.exitCode)" : retry.stderr
        throw LoginItemError.launchctlFailed(detail)
      }
    }
  }

  private static func disableSync() throws {
    let fm = FileManager.default
    let uid = getuid()
    let domainTarget = "gui/\(uid)"
    let serviceTarget = "\(domainTarget)/\(label)"

    let res = runLaunchctl(["bootout", serviceTarget])
    if res.exitCode != 0 && fm.fileExists(atPath: plistURL.path) {
      _ = runLaunchctl(["bootout", domainTarget, plistURL.path])
    }

    if fm.fileExists(atPath: plistURL.path) {
      try fm.removeItem(at: plistURL)
    }
  }

  private static func runLaunchctl(_ arguments: [String]) -> (exitCode: Int32, stderr: String) {
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/bin/launchctl")
    proc.arguments = arguments

    let errPipe = Pipe()
    proc.standardOutput = FileHandle.nullDevice
    proc.standardError = errPipe

    do {
      try proc.run()
    } catch {
      return (-1, error.localizedDescription)
    }
    proc.waitUntilExit()
    let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
    let errStr = String(decoding: errData, as: UTF8.self)
      .trimmingCharacters(in: .whitespacesAndNewlines)
    return (proc.terminationStatus, errStr)
  }
}
