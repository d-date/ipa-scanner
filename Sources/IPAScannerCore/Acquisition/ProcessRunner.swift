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
    var outPipe: [Int32] = [-1, -1]
    var errPipe: [Int32] = [-1, -1]
    guard pipe(&outPipe) == 0 else { throw ProcessRunnerError.launchFailed("pipe failed") }
    guard pipe(&errPipe) == 0 else {
      close(outPipe[0])
      close(outPipe[1])
      throw ProcessRunnerError.launchFailed("pipe failed")
    }
    let pid: pid_t
    do {
      pid = try spawn(
        executable.path, arguments, environment: environment, stdout: outPipe[1],
        stderr: errPipe[1], closeInChild: outPipe + errPipe)
    } catch {
      for fd in outPipe + errPipe { close(fd) }
      throw error
    }
    // Only the child keeps the write ends; readers see EOF once every holder exits.
    close(outPipe[1])
    close(errPipe[1])

    let collector = Collector()
    let readers = DispatchGroup()
    for (fd, isOut) in [(outPipe[0], true), (errPipe[0], false)] {
      readers.enter()
      DispatchQueue.global().async {
        collector.set(drain(fd), isOut: isOut)
        close(fd)
        readers.leave()
      }
    }
    let status = StatusBox()
    let exited = DispatchSemaphore(value: 0)
    DispatchQueue.global().async {
      var raw: Int32 = 0
      while waitpid(pid, &raw, 0) == -1 && errno == EINTR {}
      status.set(raw)
      exited.signal()
    }

    var timedOut = false
    if exited.wait(timeout: .now() + timeout) == .timedOut {
      timedOut = true
      // The child leads its own process group, so this reaches anything it forked as well.
      killpg(pid, SIGTERM)
      if exited.wait(timeout: .now() + 1) == .timedOut {
        killpg(pid, SIGKILL)
        exited.wait()
      }
    }
    // Descendants that escaped the group could still hold the pipes; never wait forever.
    if readers.wait(timeout: .now() + 2) == .timedOut { killpg(pid, SIGKILL) }
    let (stdout, stderr) = collector.get()
    return ProcessOutput(
      exitCode: exitCode(status.get()), stdout: stdout, stderr: stderr, timedOut: timedOut)
  }

  /// posix_spawn with a new process group (pgid = child pid), stdin from /dev/null and the
  /// given stdout/stderr descriptors. No shell is involved.
  private static func spawn(
    _ path: String, _ arguments: [String], environment: [String: String]?, stdout: Int32,
    stderr: Int32, closeInChild: [Int32]
  ) throws -> pid_t {
    #if canImport(Darwin)
      var actions: posix_spawn_file_actions_t?
      var attr: posix_spawnattr_t?
    #else
      var actions = posix_spawn_file_actions_t()
      var attr = posix_spawnattr_t()
    #endif
    posix_spawn_file_actions_init(&actions)
    defer { posix_spawn_file_actions_destroy(&actions) }
    posix_spawnattr_init(&attr)
    defer { posix_spawnattr_destroy(&attr) }
    posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0)
    posix_spawn_file_actions_adddup2(&actions, stdout, 1)
    posix_spawn_file_actions_adddup2(&actions, stderr, 2)
    for fd in closeInChild { posix_spawn_file_actions_addclose(&actions, fd) }
    #if canImport(Darwin)
      // Do not leak any other descriptor of this process (e.g. the open IPA) into the tool.
      let flags = POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_CLOEXEC_DEFAULT
    #else
      // glibc >= 2.34: close every inherited descriptor above stderr. Without this the tool
      // inherits whatever other threads have open (e.g. a script being written, which then
      // fails to exec with ETXTBSY).
      posix_spawn_file_actions_addclosefrom_np(&actions, 3)
      let flags = POSIX_SPAWN_SETPGROUP
    #endif
    posix_spawnattr_setflags(&attr, Int16(flags))
    posix_spawnattr_setpgroup(&attr, 0)

    let env = (environment ?? ProcessInfo.processInfo.environment).map { "\($0.key)=\($0.value)" }
    let argv = ([path] + arguments).map { strdup($0) } + [nil]
    let envp = env.map { strdup($0) } + [nil]
    defer {
      for p in argv + envp { free(p) }
    }
    var pid: pid_t = 0
    let rc = posix_spawn(&pid, path, &actions, &attr, argv, envp)
    guard rc == 0 else {
      throw ProcessRunnerError.launchFailed(String(cString: strerror(rc)))
    }
    return pid
  }

  /// Reads until EOF, keeping at most `maxCapture` bytes (the rest is drained and dropped).
  private static func drain(_ fd: Int32) -> Data {
    var data = Data()
    var buffer = [UInt8](repeating: 0, count: 64 << 10)
    while true {
      let n = buffer.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
      if n > 0 {
        if data.count < maxCapture {
          data.append(contentsOf: buffer[0..<min(n, maxCapture - data.count)])
        }
      } else if n == 0 || errno != EINTR {
        break
      }
    }
    return data
  }

  private static func exitCode(_ status: Int32) -> Int32 {
    // WIFEXITED / WEXITSTATUS, WIFSIGNALED / WTERMSIG (the macros are not imported into Swift).
    let signal = status & 0x7f
    return signal == 0 ? (status >> 8) & 0xff : 128 + signal
  }

  private final class StatusBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Int32 = 0
    func set(_ v: Int32) {
      lock.lock()
      value = v
      lock.unlock()
    }
    func get() -> Int32 {
      lock.lock()
      defer { lock.unlock() }
      return value
    }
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
