import ArgumentParser
import Foundation
import IPAScannerCore

@main
struct IPAScannerCommand: ParsableCommand {
  static let configuration = CommandConfiguration(
    commandName: "ipa-scanner",
    abstract: "Static security scanner for iOS IPA files.",
    discussion: """
      Static analysis only: anything reported as not tested was NOT verified and must not be read as safe.

      Exit codes (scan): 0 scan ok, no finding at or above --fail-on; 1 scan or acquisition error; \
      2 findings at or above --fail-on (with --baseline only new findings count); 64 usage error.
      """,
    subcommands: [Scan.self, Plugins.self, Doctor.self, Version.self])
}

func printError(_ message: String) {
  FileHandle.standardError.write(Data((Redactor.redact(message) + "\n").utf8))
}

struct Scan: ParsableCommand {
  static let configuration = CommandConfiguration(
    abstract: "Scan an IPA (local file or downloaded with ipatool).",
    discussion:
      "Exit codes: 0 ok; 1 scan/acquisition error; 2 findings at or above --fail-on (new findings only with --baseline); 64 usage."
  )

  @Option(help: "Path to a local .ipa file.") var ipa: String?
  @Option(help: "Download by bundle identifier with ipatool.") var bundleId: String?
  @Option(help: "Download by App Store ID with ipatool.") var appId: String?
  @Option(help: "Output directory (created with mode 0700).") var output = "./reports"
  @Option(help: "Comma-separated: json,html,sarif,cyclonedx.") var format = "json,html"
  @Option(help: "Exit 2 at/above this severity: critical|high|medium|low|info|none.")
  var failOn = "high"
  @Option(help: "Previous report.json; only new findings gate the exit code.")
  var baseline: String?
  @Option(help: "Path or name of the ipatool executable.") var ipatool = "ipatool"
  @Flag(help: "Let ipatool purchase a free app license if needed.") var purchase = false
  @Option(help: "FairPlay enrollment model passed to ipatool (must be chmod 600).")
  var fairplayModel: String?
  @Flag(help: "Enable OSV vulnerability lookup for identified frameworks (network).")
  var osv = false

  func validate() throws {
    guard [ipa, bundleId, appId].compactMap({ $0 }).count == 1 else {
      throw ValidationError("pass exactly one of --ipa, --bundle-id, --app-id")
    }
    if ipa != nil && (purchase || fairplayModel != nil) {
      throw ValidationError("--purchase and --fairplay-model only apply to ipatool downloads")
    }
    _ = try parsedFormats()
    guard FailThreshold(rawValue: failOn) != nil else {
      throw ValidationError(
        "--fail-on must be one of \(FailThreshold.allCases.map(\.rawValue).joined(separator: "|"))"
      )
    }
    if let fairplayModel {
      var st = stat()
      guard stat(fairplayModel, &st) == 0 else {
        throw ValidationError("--fairplay-model: file not found: \(fairplayModel)")
      }
      guard st.st_mode & 0o077 == 0 else {
        throw ValidationError(
          "--fairplay-model is readable by group/other; run `chmod 600 \(fairplayModel)`")
      }
    }
  }

  private func parsedFormats() throws -> [ReportFormat] {
    do { return try ReportFormat.parse(format) } catch { throw ValidationError("\(error)") }
  }

  func run() throws {
    let threshold = FailThreshold(rawValue: failOn) ?? .high
    let result = Result { try execute() }
    if case .failure(let error) = result { printError("error: \(error)") }
    if case .success(let done) = result { done.print(failOn: threshold) }
    let code = scanExitCode(result.map(\.report), failOn: threshold)
    if code != 0 { throw ExitCode(code) }
  }

  private struct Done {
    var report: ScanReport
    var paths: [URL]

    func print(failOn: FailThreshold) {
      let s = report.summary
      Swift.print("bundle id: \(report.app.bundleID ?? "unknown")")
      let counts = Severity.allCases.reversed().map {
        "\($0.rawValue)=\(s.bySeverity[$0.rawValue] ?? 0)"
      }
      Swift.print("findings (confirmed+potential): " + counts.joined(separator: " "))
      let notTested = (s.checksByOutcome["not_tested"] ?? 0) + (s.byStatus["not_tested"] ?? 0)
      Swift.print("not tested: \(notTested) (untested is not safe)")
      if let sev = failOn.severity {
        Swift.print(
          "gating findings (>= \(sev.rawValue)): \(report.gatingFindings(atLeast: sev).count)")
      }
      for p in paths { Swift.print("wrote \(p.path)") }
    }
  }

  private func execute() throws -> Done {
    let formats = try parsedFormats()
    let out = URL(fileURLWithPath: output)
    try prepareOutputDirectory(out)

    let ipaURL: URL
    var acquisition = AcquisitionInfo(method: "local")
    if let ipa {
      ipaURL = URL(fileURLWithPath: ipa)
    } else {
      let acquired = out.appendingPathComponent("acquired")
      try prepareOutputDirectory(acquired)
      let target: Ipatool.Target = bundleId.map { .bundleID($0) } ?? .appID(appId ?? "")
      (ipaURL, acquisition) = try Acquirer(ipatool: Ipatool.locate(ipatool)).acquire(
        target, workDirectory: acquired, purchase: purchase,
        fairplayModel: fairplayModel.map { URL(fileURLWithPath: $0) })
    }

    var report = try Scanner(plugins: makePlugins(osv: osv)).scan(
      ipa: ipaURL, acquisition: acquisition)
    if let baseline {
      do {
        let previous = try ScanReport.decode(Data(contentsOf: URL(fileURLWithPath: baseline)))
        report.applyBaseline(previous, file: URL(fileURLWithPath: baseline).lastPathComponent)
      } catch {
        throw ScanError.io("cannot read baseline \(baseline): \(error)")
      }
    }
    return Done(report: report, paths: try writeReports(report, formats: formats, to: out))
  }
}

func makePlugins(osv: Bool) -> [any ScannerPlugin] {
  guard osv else { return Scanner.defaultPlugins }
  return Scanner.defaultPlugins.map {
    $0 is FrameworksPlugin ? FrameworksPlugin(osv: OSVClient()) : $0
  }
}

struct Plugins: ParsableCommand {
  static let configuration = CommandConfiguration(
    abstract: "Plugin information.", subcommands: [List.self], defaultSubcommand: List.self)

  struct List: ParsableCommand {
    static let configuration = CommandConfiguration(abstract: "List the default plugins.")
    func run() {
      for p in Scanner.defaultPlugins { print("\(p.id)\t\(p.summary)") }
    }
  }
}

struct Version: ParsableCommand {
  static let configuration = CommandConfiguration(abstract: "Print the tool version.")
  @Flag(help: "Machine-readable output.") var json = false
  func run() {
    print(
      json ? #"{"name":"\#(ToolInfo.name)","version":"\#(ToolInfo.version)"}"# : ToolInfo.version)
  }
}

struct Doctor: ParsableCommand {
  static let configuration = CommandConfiguration(
    abstract: "Check the environment (ipatool, platform coverage). Always exits 0.")
  @Option(help: "Path or name of the ipatool executable.") var ipatool = "ipatool"
  @Flag(help: "Machine-readable output.") var json = false

  struct Info: Encodable {
    struct Tool: Encodable {
      var found: Bool
      var path: String?
      var version: String?
      var fairplayDecrypt: Bool
      var authenticated: Bool
    }
    var os: String
    var arch: String
    var ipatool: Tool
    var coverage: [String]
  }

  func run() throws {
    let env = ScanReport.Environment.current
    var tool = Info.Tool(found: false, fairplayDecrypt: false, authenticated: false)
    if let t = Ipatool.locate(ipatool) {
      tool = .init(
        found: true, path: t.executable.path, version: t.version(),
        fairplayDecrypt: t.supportsFairPlayDecrypt(), authenticated: t.isAuthenticated())
    }
    let info = Info(
      os: env.os, arch: env.arch, ipatool: tool,
      coverage: [
        "Linux and macOS have identical coverage: Mach-O, plist and code-signature parsing are pure Swift.",
        "CMS signature verification and FairPlay decryption are not done by ipa-scanner itself.",
        "Decryption only happens through ipatool with a private enrollment model on supported hosts.",
        "Local scans (--ipa) need no network; --osv and ipatool downloads do.",
      ])
    if json {
      let encoder = JSONEncoder()
      encoder.keyEncodingStrategy = .convertToSnakeCase
      encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
      print(String(decoding: try encoder.encode(info), as: UTF8.self))
      return
    }
    print("os: \(info.os) (\(info.arch))")
    if tool.found {
      print("ipatool: \(tool.path ?? "") version \(tool.version ?? "unknown")")
      print("  fairplay-decrypt: \(tool.fairplayDecrypt ? "supported" : "not supported")")
      print("  authenticated: \(tool.authenticated ? "yes" : "no")")
    } else {
      print("ipatool: not found (only needed for --bundle-id / --app-id)")
    }
    for line in info.coverage { print("- \(line)") }
  }
}
