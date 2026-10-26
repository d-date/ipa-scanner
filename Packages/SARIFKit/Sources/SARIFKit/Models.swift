import Foundation

/// Severity of a result or notification ([§3.27.10](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html#_Toc141790898)).
public enum Level: String, Codable, Sendable, Hashable {
  /// `none`, `note`, `warning` and `error`; GitHub Code Scanning maps these to severities.
  case none, note, warning, error
}

/// Evaluation outcome of a result ([§3.27.9](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html#_Toc141790897)).
public enum Kind: String, Codable, Sendable, Hashable {
  /// SARIF `kind` values; `fail` is the default when omitted.
  case notApplicable, pass, fail, review, open, informational
}

/// A user-facing message, plain text and optionally Markdown (§3.11).
public struct Message: Codable, Sendable, Hashable {
  /// Plain-text message.
  public var text: String
  /// Optional GitHub-flavored Markdown rendering of the message.
  public var markdown: String?
  /// Creates a value; optional members default to `nil` and are omitted from the JSON.
  public init(text: String, markdown: String? = nil) {
    self.text = text
    self.markdown = markdown
  }
}

/// Where an artifact lives: a URI reference, optionally relative to `uriBaseId` (§3.4).
public struct ArtifactLocation: Codable, Sendable, Hashable {
  /// URI reference of the artifact (relative, e.g. `Payload/App.app/Info.plist`).
  public var uri: String
  /// Key into `Run.originalUriBaseIds` that `uri` is relative to.
  public var uriBaseId: String?
  /// Creates a value; optional members default to `nil` and are omitted from the JSON.
  public init(uri: String, uriBaseId: String? = nil) {
    self.uri = uri
    self.uriBaseId = uriBaseId
  }
}

/// A contiguous area inside an artifact, 1-based lines and columns (§3.30).
public struct Region: Codable, Sendable, Hashable {
  /// 1-based first line.
  public var startLine: Int?
  /// 1-based first column.
  public var startColumn: Int?
  /// 1-based last line.
  public var endLine: Int?
  /// 1-based column after the region end.
  public var endColumn: Int?
  /// Creates a value; optional members default to `nil` and are omitted from the JSON.
  public init(
    startLine: Int? = nil, startColumn: Int? = nil, endLine: Int? = nil, endColumn: Int? = nil
  ) {
    self.startLine = startLine
    self.startColumn = startColumn
    self.endLine = endLine
    self.endColumn = endColumn
  }
}

/// A file location plus optional region (§3.29).
public struct PhysicalLocation: Codable, Sendable, Hashable {
  /// The artifact this location points into.
  public var artifactLocation: ArtifactLocation
  /// The area inside the artifact.
  public var region: Region?
  /// Creates a value; optional members default to `nil` and are omitted from the JSON.
  public init(artifactLocation: ArtifactLocation, region: Region? = nil) {
    self.artifactLocation = artifactLocation
    self.region = region
  }
}

/// A place associated with a result (§3.28). Only `physicalLocation` is modelled.
public struct Location: Codable, Sendable, Hashable {
  /// File-based location.
  public var physicalLocation: PhysicalLocation?
  /// Creates a value; optional members default to `nil` and are omitted from the JSON.
  public init(physicalLocation: PhysicalLocation? = nil) {
    self.physicalLocation = physicalLocation
  }
}

/// Default configuration of a rule (§3.50). Only `level` is modelled.
public struct ReportingConfiguration: Codable, Sendable, Hashable {
  /// Severity.
  public var level: Level?
  /// Creates a value; optional members default to `nil` and are omitted from the JSON.
  public init(level: Level? = nil) { self.level = level }
}

/// Metadata describing a rule (§3.49).
public struct ReportingDescriptor: Codable, Sendable, Hashable {
  /// Stable unique rule identifier.
  public var id: String
  /// Human-readable name.
  public var name: String?
  /// One-sentence rule description.
  public var shortDescription: Message
  /// Longer rule description.
  public var fullDescription: Message?
  /// Remediation guidance.
  public var help: Message?
  /// URI of further documentation.
  public var helpUri: String?
  /// Default rule configuration.
  public var defaultConfiguration: ReportingConfiguration?
  /// Free-form property bag.
  public var properties: PropertyBag?
  /// Creates a value; optional members default to `nil` and are omitted from the JSON.
  public init(
    id: String, name: String? = nil, shortDescription: Message, fullDescription: Message? = nil,
    help: Message? = nil, helpUri: String? = nil,
    defaultConfiguration: ReportingConfiguration? = nil,
    properties: PropertyBag? = nil
  ) {
    self.id = id
    self.name = name
    self.shortDescription = shortDescription
    self.fullDescription = fullDescription
    self.help = help
    self.helpUri = helpUri
    self.defaultConfiguration = defaultConfiguration
    self.properties = properties
  }
}

/// The analysis tool itself or one of its extensions (§3.19).
public struct ToolComponent: Codable, Sendable, Hashable {
  /// Human-readable name.
  public var name: String
  /// Tool or SARIF version string.
  public var version: String?
  /// Semantic version of the tool.
  public var semanticVersion: String?
  /// URI of the tool's home page.
  public var informationUri: String?
  /// Rules the tool can report; `ruleIndex` values index into this array.
  public var rules: [ReportingDescriptor]
  /// Creates a value; optional members default to `nil` and are omitted from the JSON.
  public init(
    name: String, version: String? = nil, semanticVersion: String? = nil,
    informationUri: String? = nil,
    rules: [ReportingDescriptor] = []
  ) {
    self.name = name
    self.version = version
    self.semanticVersion = semanticVersion
    self.informationUri = informationUri
    self.rules = rules
  }

  enum CodingKeys: String, CodingKey {
    case name, version, semanticVersion, informationUri, rules
  }

  /// Decodes a tool component; an omitted `rules` array becomes empty.
  public init(from decoder: any Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    name = try c.decode(String.self, forKey: .name)
    version = try c.decodeIfPresent(String.self, forKey: .version)
    semanticVersion = try c.decodeIfPresent(String.self, forKey: .semanticVersion)
    informationUri = try c.decodeIfPresent(String.self, forKey: .informationUri)
    rules = try c.decodeIfPresent([ReportingDescriptor].self, forKey: .rules) ?? []
  }
}

/// The analysis tool that produced a run (§3.18).
public struct Tool: Codable, Sendable, Hashable {
  /// The tool's primary component.
  public var driver: ToolComponent
  /// Creates a value; optional members default to `nil` and are omitted from the JSON.
  public init(driver: ToolComponent) { self.driver = driver }
}

/// A single finding (§3.27). Named `SARIFResult` to avoid shadowing `Swift.Result`; the JSON object is still a SARIF `result`.
public struct SARIFResult: Codable, Sendable, Hashable {
  /// Identifier of the rule that produced this result; should match a rule in `tool.driver.rules`.
  public var ruleId: String
  /// Index of the rule in `tool.driver.rules`.
  public var ruleIndex: Int?
  /// Severity.
  public var level: Level?
  /// Evaluation outcome.
  public var kind: Kind?
  /// Message shown to the user.
  public var message: Message
  /// Where the finding occurs.
  public var locations: [Location]?
  /// Stable fingerprints used for result matching across runs.
  public var partialFingerprints: [String: String]?
  /// Free-form property bag.
  public var properties: PropertyBag?
  /// Creates a value; optional members default to `nil` and are omitted from the JSON.
  public init(
    ruleId: String, ruleIndex: Int? = nil, level: Level? = nil, kind: Kind? = nil, message: Message,
    locations: [Location]? = nil, partialFingerprints: [String: String]? = nil,
    properties: PropertyBag? = nil
  ) {
    self.ruleId = ruleId
    self.ruleIndex = ruleIndex
    self.level = level
    self.kind = kind
    self.message = message
    self.locations = locations
    self.partialFingerprints = partialFingerprints
    self.properties = properties
  }
}

/// A tool-reported condition about the run itself, not a finding (§3.58). Named `SARIFNotification` to avoid colliding with `Foundation.Notification`.
public struct SARIFNotification: Codable, Sendable, Hashable {
  /// Severity.
  public var level: Level?
  /// Message shown to the user.
  public var message: Message
  /// Creates a value; optional members default to `nil` and are omitted from the JSON.
  public init(level: Level? = nil, message: Message) {
    self.level = level
    self.message = message
  }
}

/// How the tool was run (§3.20).
public struct Invocation: Codable, Sendable, Hashable {
  /// Whether the tool ran to completion.
  public var executionSuccessful: Bool
  /// Process exit code.
  public var exitCode: Int?
  /// Notifications raised by the tool itself.
  public var toolExecutionNotifications: [SARIFNotification]?
  /// Creates a value; optional members default to `nil` and are omitted from the JSON.
  public init(
    executionSuccessful: Bool, exitCode: Int? = nil,
    toolExecutionNotifications: [SARIFNotification]? = nil
  ) {
    self.executionSuccessful = executionSuccessful
    self.exitCode = exitCode
    self.toolExecutionNotifications = toolExecutionNotifications
  }
}

/// An artifact (file) that was scanned (§3.24).
public struct Artifact: Codable, Sendable, Hashable {
  /// Where the artifact is.
  public var location: ArtifactLocation?
  /// Media type of the artifact.
  public var mimeType: String?
  /// Size in bytes.
  public var length: Int?
  /// Creates a value; optional members default to `nil` and are omitted from the JSON.
  public init(location: ArtifactLocation? = nil, mimeType: String? = nil, length: Int? = nil) {
    self.location = location
    self.mimeType = mimeType
    self.length = length
  }
}

/// One execution of one tool (§3.14).
public struct Run: Codable, Sendable, Hashable {
  /// The tool that ran.
  public var tool: Tool
  /// Findings of this run.
  public var results: [SARIFResult]
  /// Tool invocations.
  public var invocations: [Invocation]?
  /// Artifacts that were scanned.
  public var artifacts: [Artifact]?
  /// Definitions of the `uriBaseId` keys used in this run.
  public var originalUriBaseIds: [String: ArtifactLocation]?
  /// Free-form property bag.
  public var properties: PropertyBag?
  /// Creates a value; optional members default to `nil` and are omitted from the JSON.
  public init(
    tool: Tool, results: [SARIFResult] = [], invocations: [Invocation]? = nil,
    artifacts: [Artifact]? = nil,
    originalUriBaseIds: [String: ArtifactLocation]? = nil, properties: PropertyBag? = nil
  ) {
    self.tool = tool
    self.results = results
    self.invocations = invocations
    self.artifacts = artifacts
    self.originalUriBaseIds = originalUriBaseIds
    self.properties = properties
  }

  enum CodingKeys: String, CodingKey {
    case tool, results, invocations, artifacts, originalUriBaseIds, properties
  }

  /// Decodes a run; an omitted `results` array becomes empty.
  public init(from decoder: any Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    tool = try c.decode(Tool.self, forKey: .tool)
    results = try c.decodeIfPresent([SARIFResult].self, forKey: .results) ?? []
    invocations = try c.decodeIfPresent([Invocation].self, forKey: .invocations)
    artifacts = try c.decodeIfPresent([Artifact].self, forKey: .artifacts)
    originalUriBaseIds = try c.decodeIfPresent(
      [String: ArtifactLocation].self, forKey: .originalUriBaseIds)
    properties = try c.decodeIfPresent(PropertyBag.self, forKey: .properties)
  }
}

/// The root of a SARIF 2.1.0 document (§3.13). See <https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html>.
public struct SARIFLog: Codable, Sendable, Hashable {
  /// The only SARIF version this package emits.
  public static let sarifVersion = "2.1.0"
  /// Published JSON schema, written to `$schema`.
  public static let schemaURI = "https://json.schemastore.org/sarif-2.1.0.json"

  /// Tool or SARIF version string.
  public var version: String
  /// JSON schema URI (serialized as `$schema`).
  public var schema: String
  /// The runs contained in this log.
  public var runs: [Run]

  enum CodingKeys: String, CodingKey {
    case version
    case schema = "$schema"
    case runs
  }

  /// Creates a value; optional members default to `nil` and are omitted from the JSON.
  public init(
    version: String = SARIFLog.sarifVersion, schema: String = SARIFLog.schemaURI, runs: [Run]
  ) {
    self.version = version
    self.schema = schema
    self.runs = runs
  }

  /// Decodes `$schema` as optional (defaults to ``schemaURI``); it is still always emitted.
  public init(from decoder: any Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    version = try c.decode(String.self, forKey: .version)
    schema = try c.decodeIfPresent(String.self, forKey: .schema) ?? Self.schemaURI
    runs = try c.decode([Run].self, forKey: .runs)
  }

  /// Encodes the log as JSON with sorted keys and unescaped slashes; `nil` optionals are omitted.
  public func jsonData(prettyPrinted: Bool = true) throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    if prettyPrinted { encoder.outputFormatting.insert(.prettyPrinted) }
    return try encoder.encode(self)
  }

  /// Cheap structural checks: version, rule ids/indexes, non-empty messages and descriptions,
  /// URI syntax of every modelled URI field (illegal characters, malformed percent-escapes),
  /// region bounds (lines/columns >= 1, end not before start) and `artifact.length >= -1`.
  /// This is NOT a full JSON-schema validation; use a schema validator for that.
  /// - Returns: human-readable problems; empty when none were found.
  public func validate() -> [String] {
    var problems: [String] = []
    if version != Self.sarifVersion {
      problems.append("version must be \(Self.sarifVersion), got \"\(version)\"")
    }
    func checkURI(_ uri: String?, _ at: String) {
      if let uri, !Self.isValidURIReference(uri) {
        problems.append("\(at): invalid uri \"\(uri)\"")
      }
    }
    func checkText(_ m: Message?, _ at: String) {
      if let m, m.text.isEmpty { problems.append("\(at): text must not be empty") }
    }
    for (r, run) in runs.enumerated() {
      let rules = run.tool.driver.rules
      checkURI(run.tool.driver.informationUri, "runs[\(r)].tool.driver.informationUri")
      var seen = Set<String>()
      for (n, rule) in rules.enumerated() {
        if !seen.insert(rule.id).inserted {
          problems.append("runs[\(r)]: duplicate rule id \"\(rule.id)\"")
        }
        let at = "runs[\(r)].tool.driver.rules[\(n)]"
        checkText(rule.shortDescription, "\(at).shortDescription")
        checkText(rule.fullDescription, "\(at).fullDescription")
        checkText(rule.help, "\(at).help")
        checkURI(rule.helpUri, "\(at).helpUri")
      }
      for (key, loc) in run.originalUriBaseIds ?? [:] {
        checkURI(loc.uri, "runs[\(r)].originalUriBaseIds[\"\(key)\"]")
      }
      for (a, artifact) in (run.artifacts ?? []).enumerated() {
        checkURI(artifact.location?.uri, "runs[\(r)].artifacts[\(a)].location")
        if let len = artifact.length, len < -1 {
          problems.append("runs[\(r)].artifacts[\(a)]: length must be >= -1, got \(len)")
        }
      }
      for (n, inv) in (run.invocations ?? []).enumerated() {
        for (k, note) in (inv.toolExecutionNotifications ?? []).enumerated() {
          checkText(
            note.message, "runs[\(r)].invocations[\(n)].toolExecutionNotifications[\(k)].message")
        }
      }
      for (i, result) in run.results.enumerated() {
        let at = "runs[\(r)].results[\(i)]"
        if !seen.contains(result.ruleId) {
          problems.append("\(at): ruleId \"\(result.ruleId)\" is not defined in tool.driver.rules")
        }
        if let idx = result.ruleIndex {
          if !rules.indices.contains(idx) {
            problems.append("\(at): ruleIndex \(idx) is out of range")
          } else if rules[idx].id != result.ruleId {
            problems.append(
              "\(at): ruleIndex \(idx) refers to \"\(rules[idx].id)\", not \"\(result.ruleId)\"")
          }
        }
        if result.message.text.isEmpty { problems.append("\(at): message.text must not be empty") }
        for (l, loc) in (result.locations ?? []).enumerated() {
          let lat = "\(at).locations[\(l)]"
          checkURI(loc.physicalLocation?.artifactLocation.uri, lat)
          if let region = loc.physicalLocation?.region {
            problems.append(contentsOf: Self.regionProblems(region).map { "\(lat): \($0)" })
          }
        }
      }
    }
    return problems
  }

  private static func regionProblems(_ r: Region) -> [String] {
    var p: [String] = []
    for (name, v) in [
      ("startLine", r.startLine), ("startColumn", r.startColumn), ("endLine", r.endLine),
      ("endColumn", r.endColumn),
    ] {
      if let v, v < 1 { p.append("region.\(name) must be >= 1, got \(v)") }
    }
    if let s = r.startLine, let e = r.endLine, e < s {
      p.append("region.endLine \(e) is before startLine \(s)")
    }
    // endLine defaults to startLine when omitted, so columns are comparable in that case too.
    if let sc = r.startColumn, let ec = r.endColumn, ec < sc,
      r.endLine == nil || r.endLine == r.startLine
    {
      p.append("region.endColumn \(ec) is before startColumn \(sc) on the same line")
    }
    return p
  }

  // Foundation's URL(string:) percent-encodes bad input instead of failing, so check characters directly.
  private static func isValidURIReference(_ uri: String) -> Bool {
    let u = Array(uri.utf8)
    if u.isEmpty { return false }
    for (i, b) in u.enumerated() {
      if b <= 0x20 || b == 0x7F || "\\<>\"{}|^`".utf8.contains(b) { return false }
      if b == 0x25 {
        guard i + 2 < u.count, u[i + 1].isHexDigit, u[i + 2].isHexDigit else { return false }
      }
    }
    return !uri.unicodeScalars.contains { $0.value > 0x7F && $0.properties.isWhitespace }
  }
}

extension UInt8 {
  fileprivate var isHexDigit: Bool {
    (0x30...0x39).contains(self) || (0x41...0x46).contains(self) || (0x61...0x66).contains(self)
  }
}
