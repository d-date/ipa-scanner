import Foundation

#if canImport(Glibc)
  import Glibc
#endif

/// Removes values that must never reach logs or reports (account e-mails, tokens, long opaque strings).
public enum Redactor {
  public static func redact(_ text: String) -> String {
    var s = text
    let patterns = [
      (#"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"#, "[redacted-email]"),
      (#"\+?\d[\d \-]{8,}\d"#, "[redacted-number]"),
      (
        #"(?i)(password|passphrase|token|cookie|authorization|dsid)(["':= ]+)[^\s"',]+"#,
        "$1$2[redacted]"
      ),
      (#"[A-Za-z0-9+/=_-]{32,}"#, "[redacted]"),
    ]
    for (pattern, template) in patterns {
      guard let re = try? NSRegularExpression(pattern: pattern) else { continue }
      s = re.stringByReplacingMatches(
        in: s, range: NSRange(s.startIndex..., in: s), withTemplate: template)
    }
    return String(s.prefix(2000))
  }
}

/// Thin wrapper around the `ipatool` CLI (DrWhax fork for FairPlay). Authentication is left entirely to
/// `ipatool auth login`; this type never handles Apple ID credentials.
public struct Ipatool: Sendable {
  public enum Target: Sendable {
    case appID(String)
    case bundleID(String)
  }

  public var executable: URL
  public var commandTimeout: TimeInterval = 60
  public var downloadTimeout: TimeInterval = 30 * 60
  public var maxAttempts = 3
  /// Seconds before retry n is 2^n * this value.
  public var retryBaseDelay: TimeInterval = 2

  public init(executable: URL) {
    self.executable = executable
  }

  public static func locate(_ nameOrPath: String = "ipatool") -> Ipatool? {
    ProcessRunner.which(nameOrPath).map(Ipatool.init(executable:))
  }

  private func run(_ args: [String], timeout: TimeInterval? = nil) throws -> ProcessOutput {
    try ProcessRunner.run(
      executable, ["--non-interactive"] + args, timeout: timeout ?? commandTimeout)
  }

  public func version() -> String? {
    guard let out = try? run(["--version"]), out.exitCode == 0 else { return nil }
    return Self.parseVersion(String(decoding: out.stdout, as: UTF8.self))
  }

  /// `ipatool --version` prints e.g. "ipatool version 2.7.0"; keep only the version token.
  static func parseVersion(_ output: String) -> String? {
    output.split(whereSeparator: \.isWhitespace).last.map(String.init)
  }

  /// True when `ipatool auth info` succeeds. Its output contains the account e-mail and is discarded.
  public func isAuthenticated() -> Bool {
    (try? run(["--format", "json", "auth", "info"]))?.exitCode == 0
  }

  /// True when this build ships the DrWhax `fairplay-decrypt` command.
  public func supportsFairPlayDecrypt() -> Bool {
    guard let out = try? run(["--help"]) else { return false }
    return String(decoding: out.stdout + out.stderr, as: UTF8.self).contains("fairplay-decrypt")
  }

  public struct AppMetadata: Codable, Sendable {
    public var id: Int64?
    public var bundleID: String?
    public var name: String?
    public var version: String?
  }

  /// Looks the app up through `ipatool search`; exact bundle-id match only.
  public func lookup(bundleID: String) -> AppMetadata? {
    struct SearchOutput: Decodable { var apps: [AppMetadata]? }
    guard let out = try? run(["--format", "json", "search", "--limit", "10", "--", bundleID]),
      out.exitCode == 0
    else {
      return nil
    }
    for line in String(decoding: out.stdout, as: UTF8.self).split(separator: "\n") {
      if let parsed = try? JSONDecoder().decode(SearchOutput.self, from: Data(line.utf8)),
        let match = parsed.apps?.first(where: { $0.bundleID == bundleID })
      {
        return match
      }
    }
    return nil
  }

  /// Downloads with retries. Returns the number of attempts used.
  public func download(_ target: Target, to output: URL, purchase: Bool = false) throws -> Int {
    // `--flag=value` keeps values that start with "-" from being parsed as options.
    var args = ["--format", "json", "download", "--output=\(output.path)"]
    switch target {
    case .appID(let id): args.append("--app-id=\(id)")
    case .bundleID(let id): args.append("--bundle-identifier=\(id)")
    }
    if purchase { args.append("--purchase") }
    var lastError = ""
    for attempt in 1...max(1, maxAttempts) {
      try? FileManager.default.removeItem(at: output)
      let out = try run(args, timeout: downloadTimeout)
      if out.exitCode == 0, !out.timedOut, FileManager.default.fileExists(atPath: output.path) {
        return attempt
      }
      lastError =
        out.timedOut
        ? "timed out after \(Int(downloadTimeout))s"
        : Redactor.redact(String(decoding: out.stderr + out.stdout, as: UTF8.self))
      if attempt < maxAttempts {
        Thread.sleep(forTimeInterval: retryBaseDelay * pow(2, Double(attempt - 1)))
      }
    }
    try? FileManager.default.removeItem(at: output)
    throw ScanError.acquisition(
      "ipatool download failed after \(maxAttempts) attempts: \(lastError)")
  }

  /// Runs `ipatool fairplay-decrypt`. The private decryption report is written next to `output` with 0600
  /// permissions by ipatool and is never copied into scan reports.
  public func fairplayDecrypt(input: URL, model: URL, output: URL, report: URL) throws {
    let out = try run(
      [
        "--format", "json", "fairplay-decrypt", "--input=\(input.path)", "--model=\(model.path)",
        "--output=\(output.path)", "--report=\(report.path)",
      ], timeout: downloadTimeout)
    guard out.exitCode == 0, !out.timedOut, FileManager.default.fileExists(atPath: output.path)
    else {
      let detail =
        out.timedOut
        ? "timed out" : Redactor.redact(String(decoding: out.stderr + out.stdout, as: UTF8.self))
      throw ScanError.acquisition("fairplay-decrypt failed: \(detail)")
    }
  }
}

/// Resolves the IPA to scan: either a local file or an ipatool download (optionally FairPlay-decrypted).
public struct Acquirer: Sendable {
  public var ipatool: Ipatool?

  public init(ipatool: Ipatool?) {
    self.ipatool = ipatool
  }

  public func acquire(
    _ target: Ipatool.Target, workDirectory: URL, purchase: Bool, fairplayModel: URL?
  ) throws -> (URL, AcquisitionInfo) {
    guard let ipatool else {
      throw ScanError.acquisition(
        "ipatool not found; install it or pass --ipatool PATH (or scan a local file with --ipa)")
    }
    var info = AcquisitionInfo(method: "ipatool")
    // Basename only: reports get shared and the full path can contain the local user name.
    info.ipatoolPath = ipatool.executable.lastPathComponent
    info.ipatoolVersion = ipatool.version()
    guard ipatool.isAuthenticated() else {
      throw ScanError.acquisition("ipatool is not authenticated; run `ipatool auth login` first")
    }
    let name: String
    switch target {
    case .appID(let id):
      guard id.range(of: #"\A[0-9]{1,20}\z"#, options: .regularExpression) != nil else {
        throw ScanError.acquisition("App Store ID must be numeric")
      }
      info.appID = id
      name = id
    case .bundleID(let id):
      guard
        id.range(of: #"\A[A-Za-z0-9][A-Za-z0-9.-]{0,254}\z"#, options: .regularExpression) != nil
      else {
        throw ScanError.acquisition("invalid bundle identifier")
      }
      info.bundleID = id
      name = id
      if let meta = ipatool.lookup(bundleID: id), let appID = meta.id { info.appID = String(appID) }
    }
    try Self.preparePrivateDirectory(workDirectory)
    let encrypted = workDirectory.appendingPathComponent("\(name).ipa")
    info.attempts = try ipatool.download(target, to: encrypted, purchase: purchase)
    info.downloadedAt = ISO8601DateFormatter().string(from: Date())

    guard let fairplayModel else { return (encrypted, info) }
    info.encryptedIPASHA256 = try ScanContext.sha256(of: encrypted)
    guard ipatool.supportsFairPlayDecrypt() else {
      info.fairplay = "unsupported"
      info.fairplayDetail =
        "this ipatool build has no fairplay-decrypt command (DrWhax fork required)"
      return (encrypted, info)
    }
    let decrypted = workDirectory.appendingPathComponent("\(name).decrypted.ipa")
    let report = workDirectory.appendingPathComponent("\(name).fairplay-report.json")
    do {
      try ipatool.fairplayDecrypt(
        input: encrypted, model: fairplayModel, output: decrypted, report: report)
      info.fairplay = "decrypted"
      return (decrypted, info)
    } catch {
      // Fall back to the encrypted IPA: everything outside the encrypted __TEXT range is still analysable.
      info.fairplay = "failed"
      info.fairplayDetail = "\(error)"
      return (encrypted, info)
    }
  }

  /// Creates `dir` with 0700, or accepts an existing one only if it is a real directory owned by us;
  /// otherwise another local user could read or swap the downloaded IPA.
  static func preparePrivateDirectory(_ dir: URL) throws {
    var st = stat()
    if lstat(dir.path, &st) == 0 {
      guard st.st_mode & S_IFMT == S_IFDIR, st.st_uid == getuid() else {
        throw ScanError.acquisition("\(dir.path) is not a directory owned by the current user")
      }
      guard chmod(dir.path, 0o700) == 0 else {
        throw ScanError.acquisition("cannot chmod \(dir.path)")
      }
    } else {
      try FileManager.default.createDirectory(
        at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    }
  }
}
