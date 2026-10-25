import Foundation

/// Impact of a finding if it is real. Independent from `Confidence`.
public enum Severity: String, Codable, Sendable, CaseIterable, Comparable {
  case info, low, medium, high, critical

  private var rank: Int { Self.allCases.firstIndex(of: self)! }
  public static func < (lhs: Severity, rhs: Severity) -> Bool { lhs.rank < rhs.rank }
}

/// How sure the scanner is that the evidence supports the finding.
public enum Confidence: String, Codable, Sendable, CaseIterable {
  case low, medium, high
}

public enum FindingStatus: String, Codable, Sendable, CaseIterable {
  /// Static evidence proves the issue.
  case confirmed
  /// Needs further (often dynamic) verification.
  case potential
  /// Context useful for a security review, not an issue by itself.
  case informational
  /// Analysis preconditions were missing; never to be read as "safe".
  case notTested = "not_tested"
  /// Check does not apply to this app.
  case notApplicable = "not_applicable"
}

/// Minimal JSON value used for finding evidence so reports stay schema-stable.
public enum JSONValue: Codable, Sendable, Hashable {
  case string(String)
  case int(Int)
  case double(Double)
  case bool(Bool)
  case array([JSONValue])
  case object([String: JSONValue])
  case null

  public init(from decoder: Decoder) throws {
    let c = try decoder.singleValueContainer()
    if c.decodeNil() {
      self = .null
    } else if let v = try? c.decode(Bool.self) {
      self = .bool(v)
    } else if let v = try? c.decode(Int.self) {
      self = .int(v)
    } else if let v = try? c.decode(Double.self) {
      self = .double(v)
    } else if let v = try? c.decode(String.self) {
      self = .string(v)
    } else if let v = try? c.decode([JSONValue].self) {
      self = .array(v)
    } else {
      self = .object(try c.decode([String: JSONValue].self))
    }
  }

  public func encode(to encoder: Encoder) throws {
    var c = encoder.singleValueContainer()
    switch self {
    case .string(let v): try c.encode(v)
    case .int(let v): try c.encode(v)
    case .double(let v): try c.encode(v)
    case .bool(let v): try c.encode(v)
    case .array(let v): try c.encode(v)
    case .object(let v): try c.encode(v)
    case .null: try c.encodeNil()
    }
  }
}

extension JSONValue: ExpressibleByStringLiteral, ExpressibleByBooleanLiteral,
  ExpressibleByIntegerLiteral
{
  public init(stringLiteral value: String) { self = .string(value) }
  public init(booleanLiteral value: Bool) { self = .bool(value) }
  public init(integerLiteral value: Int) { self = .int(value) }
}

public struct Finding: Codable, Sendable, Hashable {
  public var id: String
  public var title: String
  public var severity: Severity
  public var confidence: Confidence
  public var status: FindingStatus
  public var category: String
  public var masvs: [String]
  public var mastg: [String]
  /// Path inside the IPA, e.g. `Payload/App.app/Info.plist`.
  public var location: String?
  /// Never contains raw secret values; secrets are masked before they get here.
  public var evidence: [String: JSONValue]
  public var description: String
  public var impact: String
  public var remediation: String
  public var references: [String]
  /// Plugin that produced the finding.
  public var plugin: String
  /// Set when a baseline report was supplied: "new" or "unchanged".
  public var baselineState: String?

  public init(
    id: String, title: String, severity: Severity, confidence: Confidence, status: FindingStatus,
    category: String, masvs: [String] = [], mastg: [String] = [], location: String? = nil,
    evidence: [String: JSONValue] = [:], description: String, impact: String = "",
    remediation: String = "", references: [String] = [], plugin: String = ""
  ) {
    self.id = id
    self.title = title
    self.severity = severity
    self.confidence = confidence
    self.status = status
    self.category = category
    self.masvs = masvs
    self.mastg = mastg
    self.location = location
    self.evidence = evidence
    self.description = description
    self.impact = impact
    self.remediation = remediation
    self.references = references
    self.plugin = plugin
  }

  /// Stable key for baseline comparison (independent of wording changes).
  public var fingerprint: String {
    "\(id)|\(location ?? "")|\(evidence["key"].map { "\($0)" } ?? "")"
  }

  enum CodingKeys: String, CodingKey {
    case id, title, severity, confidence, status, category, masvs, mastg, location, evidence
    case description, impact, remediation, references, plugin
    case baselineState = "baseline_state"
  }
}

/// Record of one check: what method was used, how much could be covered, and why not.
public struct CheckRecord: Codable, Sendable, Hashable {
  public enum Outcome: String, Codable, Sendable {
    /// Ran with full input.
    case completed
    /// Ran on part of the input (e.g. encrypted ranges skipped).
    case partial
    /// Could not run; `reason` explains why.
    case notTested = "not_tested"
    case notApplicable = "not_applicable"
    /// Crashed or threw; `reason` holds the error.
    case failed
  }

  public var plugin: String
  public var check: String
  public var method: String
  public var outcome: Outcome
  public var reason: String?
  public var masvs: [String]
  public var mastg: [String]

  public init(
    plugin: String, check: String, method: String, outcome: Outcome, reason: String? = nil,
    masvs: [String] = [], mastg: [String] = []
  ) {
    self.plugin = plugin
    self.check = check
    self.method = method
    self.outcome = outcome
    self.reason = reason
    self.masvs = masvs
    self.mastg = mastg
  }
}

/// A third-party component found inside the IPA (framework / dylib / bundle).
public struct Component: Codable, Sendable, Hashable {
  public var name: String
  public var bundleIdentifier: String?
  public var version: String?
  /// Whether `version` is trustworthy enough for vulnerability matching.
  public var versionConfidence: Confidence
  public var path: String
  public var executableSHA256: String?
  public var teamIdentifier: String?
  public var licenseFiles: [String]
  /// Package URL when the component maps to a known upstream package.
  public var purl: String?
  /// Human-readable reasons this component/version was identified.
  public var evidence: [String]

  public init(
    name: String, bundleIdentifier: String? = nil, version: String? = nil,
    versionConfidence: Confidence = .low, path: String, executableSHA256: String? = nil,
    teamIdentifier: String? = nil, licenseFiles: [String] = [], purl: String? = nil,
    evidence: [String] = []
  ) {
    self.name = name
    self.bundleIdentifier = bundleIdentifier
    self.version = version
    self.versionConfidence = versionConfidence
    self.path = path
    self.executableSHA256 = executableSHA256
    self.teamIdentifier = teamIdentifier
    self.licenseFiles = licenseFiles
    self.purl = purl
    self.evidence = evidence
  }

  enum CodingKeys: String, CodingKey {
    case name, version, path, purl, evidence
    case bundleIdentifier = "bundle_identifier"
    case versionConfidence = "version_confidence"
    case executableSHA256 = "executable_sha256"
    case teamIdentifier = "team_identifier"
    case licenseFiles = "license_files"
  }
}

/// What a plugin returns from one scan.
public struct PluginResult: Sendable {
  public var findings: [Finding]
  public var checks: [CheckRecord]
  public var components: [Component]

  public init(findings: [Finding] = [], checks: [CheckRecord] = [], components: [Component] = []) {
    self.findings = findings
    self.checks = checks
    self.components = components
  }
}

/// A scanner plugin. Plugins are pure static analysis: they must never execute code from the IPA.
public protocol ScannerPlugin: Sendable {
  var id: String { get }
  var summary: String { get }
  func scan(_ context: ScanContext) -> PluginResult
}
