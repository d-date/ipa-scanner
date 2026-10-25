import Foundation

public enum ToolInfo {
  public static let name = "ipa-scanner"
  public static let version = "0.1.0"
  public static let informationURI = "https://github.com/d-date/ipa-scanner"
}

/// How the IPA was obtained. Never contains Apple ID credentials or account identifiers.
public struct AcquisitionInfo: Codable, Sendable, Hashable {
  public var method: String  // "local" or "ipatool"
  public var ipatoolPath: String?
  public var ipatoolVersion: String?
  public var appID: String?
  public var bundleID: String?
  public var attempts: Int?
  public var downloadedAt: String?
  /// FairPlay handling: "not_requested", "decrypted", "failed", "unsupported".
  public var fairplay: String
  public var fairplayDetail: String?
  public var encryptedIPASHA256: String?

  public init(method: String, fairplay: String = "not_requested") {
    self.method = method
    self.fairplay = fairplay
  }

  enum CodingKeys: String, CodingKey {
    case method, attempts, fairplay
    case ipatoolPath = "ipatool_path"
    case ipatoolVersion = "ipatool_version"
    case appID = "app_id"
    case bundleID = "bundle_id"
    case downloadedAt = "downloaded_at"
    case fairplayDetail = "fairplay_detail"
    case encryptedIPASHA256 = "encrypted_ipa_sha256"
  }
}

public struct ScanReport: Codable, Sendable {
  public struct Tool: Codable, Sendable {
    public var name = ToolInfo.name
    public var version = ToolInfo.version
    public var plugins: [String]
  }

  public struct Environment: Codable, Sendable {
    public var os: String
    public var arch: String
    /// Analysis is pure Swift, so coverage is identical on Linux and macOS.
    public var notes: [String]

    public static var current: Environment {
      #if os(Linux)
        let os = "linux"
      #elseif os(macOS)
        let os = "macos"
      #else
        let os = "other"
      #endif
      #if arch(arm64)
        let arch = "arm64"
      #elseif arch(x86_64)
        let arch = "x86_64"
      #else
        let arch = "other"
      #endif
      return Environment(
        os: "\(os) \(ProcessInfo.processInfo.operatingSystemVersionString)", arch: arch,
        notes: [
          "Mach-O, code signature and plist parsing are pure Swift; Linux and macOS have identical coverage.",
          "Code-signature (CMS) and provisioning-profile cryptographic validity are not verified on any platform.",
        ])
    }
  }

  public struct Source: Codable, Sendable {
    public var file: String
    public var sha256: String
    public var sizeBytes: UInt64
    public var acquisition: AcquisitionInfo

    enum CodingKeys: String, CodingKey {
      case file, sha256, acquisition
      case sizeBytes = "size_bytes"
    }
  }

  public struct App: Codable, Sendable {
    public var bundleID: String?
    public var name: String?
    public var version: String?
    public var build: String?
    public var minimumOS: String?
    public var executable: String?
    public var path: String

    enum CodingKeys: String, CodingKey {
      case name, version, build, executable, path
      case bundleID = "bundle_id"
      case minimumOS = "minimum_os"
    }
  }

  public struct Summary: Codable, Sendable {
    /// Counts of confirmed + potential findings per severity.
    public var bySeverity: [String: Int]
    public var byStatus: [String: Int]
    public var total: Int
    public var checksByOutcome: [String: Int]

    enum CodingKeys: String, CodingKey {
      case total
      case bySeverity = "by_severity"
      case byStatus = "by_status"
      case checksByOutcome = "checks_by_outcome"
    }
  }

  public struct Baseline: Codable, Sendable {
    public var file: String
    public var new: Int
    public var unchanged: Int
    /// Fingerprints present in the baseline but no longer found.
    public var resolved: [String]
  }

  public var schemaVersion = "1.0"
  public var generatedAt: String
  public var tool: Tool
  public var environment: Environment
  public var source: Source
  public var app: App
  public var summary: Summary
  public var findings: [Finding]
  public var checks: [CheckRecord]
  public var mastgCoverage: [MASTGCoverage]
  public var components: [Component]
  public var limitations: [String]
  public var baseline: Baseline?
  public var scope =
    "Static analysis of the IPA package only. No runtime instrumentation, traffic interception or backend testing. Findings are candidates for human review."

  enum CodingKeys: String, CodingKey {
    case tool, environment, source, app, summary, findings, checks, components, limitations,
      baseline, scope
    case schemaVersion = "schema_version"
    case generatedAt = "generated_at"
    case mastgCoverage = "mastg_coverage"
  }

  /// Findings that count towards `--fail-on`: actionable statuses only, and only new ones when a baseline was given.
  public func gatingFindings(atLeast threshold: Severity) -> [Finding] {
    findings.filter {
      ($0.status == .confirmed || $0.status == .potential) && $0.severity >= threshold
        && (baseline == nil || $0.baselineState == "new")
    }
  }

  public static func decode(_ data: Data) throws -> ScanReport {
    try JSONDecoder().decode(ScanReport.self, from: data)
  }

  public func jsonData() throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    return try encoder.encode(self)
  }
}
