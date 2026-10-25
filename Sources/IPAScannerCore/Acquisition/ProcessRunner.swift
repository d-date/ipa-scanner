import Foundation

#if canImport(Glibc)
  import Glibc
#endif

public struct ProcessOutput: Sendable {
  public var exitCode: Int32
  public var stdout: Data
  public var stderr: Data
  public var timedOut: Bool
}

public enum ProcessRunnerError: Error, CustomStringConvertible {
  case notFound(String)
  case launchFailed(String)

  public var description: String {
    switch self {
    case .notFound(let p): "executable not found: \(p)"
    case .launchFailed(let m): "failed to launch: \(m)"
    }
  }
}

/// Runs external tools without a shell (arguments are passed as an array, so no injection) with a hard timeout.
public enum ProcessRunner {
  /// Captured output is truncated beyond this many bytes per stream.
  static let maxCapture = 4 << 20

  public static func run(
    _ executable: URL, _ arguments: [String], timeout: TimeInterval,
    environment: [String: String]? = nil
  ) throws -> ProcessOutput {
    guard FileManager.default.isExecutableFile(atPath: executable.path) else {
      throw ProcessRunnerError.notFound(executable.path)
    }
    let process = Process()
    process.executableURL = executable
    process.arguments = arguments
    if let environment { process.environment = environment }
    process.standardInput = FileHandle.nullDevice
    let out = Pipe()
    let err = Pipe()
    process.standardOutput = out
    process.standardError = err

    let collector = Collector()
    let group = DispatchGroup()
    for (pipe, isOut) in [(out, true), (err, false)] {
      group.enter()
      DispatchQueue.global().async {
        var data = Data()
        while true {
          let chunk = pipe.fileHandleForReading.availableData
          if chunk.isEmpty { break }
          if data.count < maxCapture { data.append(chunk.prefix(maxCapture - data.count)) }
        }
        collector.set(data, isOut: isOut)
        group.leave()
      }
    }
    let exited = DispatchSemaphore(value: 0)
    process.terminationHandler = { _ in exited.signal() }
    do {
      try process.run()
    } catch {
      // Close write ends so the reader threads see EOF instead of blocking forever.
      try? out.fileHandleForWriting.close()
      try? err.fileHandleForWriting.close()
      throw ProcessRunnerError.launchFailed(error.localizedDescription)
    }
    // Linux keeps the parent write ends open, so readers would never see EOF without this.
    try? out.fileHandleForWriting.close()
    try? err.fileHandleForWriting.close()
    var timedOut = false
    // shortcut: only the direct child is signalled; grandchildren that ignore the parent's death can
    // outlive the timeout. Upgrade to a process group (posix_spawn + killpg) if ipatool starts forking.
    if exited.wait(timeout: .now() + timeout) == .timedOut {
      timedOut = true
      process.terminate()
      // SIGTERM can be ignored (dispositions are inherited, e.g. under some test runners), so escalate fast.
      if exited.wait(timeout: .now() + 1) == .timedOut {
        kill(process.processIdentifier, SIGKILL)
        exited.wait()
      }
    }
    // Children may keep the pipes open; do not wait forever for EOF.
    _ = group.wait(timeout: .now() + 5)
    let (stdout, stderr) = collector.get()
    return ProcessOutput(
      exitCode: process.terminationStatus, stdout: stdout, stderr: stderr, timedOut: timedOut)
  }

  /// Resolves a bare command name through PATH; paths are returned as-is.
  public static func which(_ name: String) -> URL? {
    if name.contains("/") {
      return FileManager.default.isExecutableFile(atPath: name) ? URL(fileURLWithPath: name) : nil
    }
    let path =
      ProcessInfo.processInfo.environment["PATH"]
      ?? "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"
    for dir in path.split(separator: ":") {
      let candidate = URL(fileURLWithPath: String(dir)).appendingPathComponent(name)
      if FileManager.default.isExecutableFile(atPath: candidate.path) { return candidate }
    }
    return nil
  }

  private final class Collector: @unchecked Sendable {
    private let lock = NSLock()
    private var out = Data()
    private var err = Data()
    func set(_ data: Data, isOut: Bool) {
      lock.lock()
      if isOut { out = data } else { err = data }
      lock.unlock()
    }
    func get() -> (Data, Data) {
      lock.lock()
      defer { lock.unlock() }
      return (out, err)
    }
  }
}
