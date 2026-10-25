import Foundation

public enum Level: String, Codable, Sendable, Hashable {
  case none, note, warning, error
}

public enum Kind: String, Codable, Sendable, Hashable {
  case notApplicable, pass, fail, review, open, informational
}

public struct Message: Codable, Sendable, Hashable {
  public var text: String
  public var markdown: String?
  public init(text: String, markdown: String? = nil) {
    self.text = text
    self.markdown = markdown
  }
}

public struct ArtifactLocation: Codable, Sendable, Hashable {
  public var uri: String
  public var uriBaseId: String?
  public init(uri: String, uriBaseId: String? = nil) {
    self.uri = uri
    self.uriBaseId = uriBaseId
  }
}

public struct Region: Codable, Sendable, Hashable {
  public var startLine: Int?
  public var startColumn: Int?
  public var endLine: Int?
  public var endColumn: Int?
  public init(
    startLine: Int? = nil, startColumn: Int? = nil, endLine: Int? = nil, endColumn: Int? = nil
  ) {
    self.startLine = startLine
    self.startColumn = startColumn
    self.endLine = endLine
    self.endColumn = endColumn
  }
}

public struct PhysicalLocation: Codable, Sendable, Hashable {
  public var artifactLocation: ArtifactLocation
  public var region: Region?
  public init(artifactLocation: ArtifactLocation, region: Region? = nil) {
    self.artifactLocation = artifactLocation
    self.region = region
  }
}

public struct Location: Codable, Sendable, Hashable {
  public var physicalLocation: PhysicalLocation?
  public init(physicalLocation: PhysicalLocation? = nil) {
    self.physicalLocation = physicalLocation
  }
}

public struct ReportingConfiguration: Codable, Sendable, Hashable {
  public var level: Level?
  public init(level: Level? = nil) { self.level = level }
}

public struct ReportingDescriptor: Codable, Sendable, Hashable {
  public var id: String
  public var name: String?
  public var shortDescription: Message
  public var fullDescription: Message?
  public var help: Message?
  public var helpUri: String?
  public var defaultConfiguration: ReportingConfiguration?
  public var properties: PropertyBag?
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

public struct ToolComponent: Codable, Sendable, Hashable {
  public var name: String
  public var version: String?
  public var semanticVersion: String?
  public var informationUri: String?
  public var rules: [ReportingDescriptor]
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
}

public struct Tool: Codable, Sendable, Hashable {
  public var driver: ToolComponent
  public init(driver: ToolComponent) { self.driver = driver }
}

public struct Result: Codable, Sendable, Hashable {
  public var ruleId: String
  public var ruleIndex: Int?
  public var level: Level?
  public var kind: Kind?
  public var message: Message
  public var locations: [Location]?
  public var partialFingerprints: [String: String]?
  public var properties: PropertyBag?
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

public struct Notification: Codable, Sendable, Hashable {
  public var level: Level?
  public var message: Message
  public init(level: Level? = nil, message: Message) {
    self.level = level
    self.message = message
  }
}

public struct Invocation: Codable, Sendable, Hashable {
  public var executionSuccessful: Bool
  public var exitCode: Int?
  public var toolExecutionNotifications: [Notification]?
  public init(
    executionSuccessful: Bool, exitCode: Int? = nil,
    toolExecutionNotifications: [Notification]? = nil
  ) {
    self.executionSuccessful = executionSuccessful
    self.exitCode = exitCode
    self.toolExecutionNotifications = toolExecutionNotifications
  }
}

public struct Artifact: Codable, Sendable, Hashable {
  public var location: ArtifactLocation?
  public var mimeType: String?
  public var length: Int?
  public init(location: ArtifactLocation? = nil, mimeType: String? = nil, length: Int? = nil) {
    self.location = location
    self.mimeType = mimeType
    self.length = length
  }
}

public struct Run: Codable, Sendable, Hashable {
  public var tool: Tool
  public var results: [Result]
  public var invocations: [Invocation]?
  public var artifacts: [Artifact]?
  public var originalUriBaseIds: [String: ArtifactLocation]?
  public var properties: PropertyBag?
  public init(
    tool: Tool, results: [Result] = [], invocations: [Invocation]? = nil,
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
}

public struct SARIFLog: Codable, Sendable, Hashable {
  public static let sarifVersion = "2.1.0"
  public static let schemaURI = "https://json.schemastore.org/sarif-2.1.0.json"

  public var version: String
  public var schema: String
  public var runs: [Run]

  enum CodingKeys: String, CodingKey {
    case version
    case schema = "$schema"
    case runs
  }

  public init(
    version: String = SARIFLog.sarifVersion, schema: String = SARIFLog.schemaURI, runs: [Run]
  ) {
    self.version = version
    self.schema = schema
    self.runs = runs
  }

  public func jsonData(prettyPrinted: Bool = true) throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    if prettyPrinted { encoder.outputFormatting.insert(.prettyPrinted) }
    return try encoder.encode(self)
  }

  /// Structural problems only (not a full JSON-schema validation); empty means none found.
  public func validate() -> [String] {
    var problems: [String] = []
    if version != Self.sarifVersion {
      problems.append("version must be \(Self.sarifVersion), got \"\(version)\"")
    }
    for (r, run) in runs.enumerated() {
      let rules = run.tool.driver.rules
      var seen = Set<String>()
      for rule in rules where !seen.insert(rule.id).inserted {
        problems.append("runs[\(r)]: duplicate rule id \"\(rule.id)\"")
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
          if let uri = loc.physicalLocation?.artifactLocation.uri, !Self.isValidURIReference(uri) {
            problems.append("\(at).locations[\(l)]: invalid uri \"\(uri)\"")
          }
        }
        if let line = result.locations?.compactMap({ $0.physicalLocation?.region?.startLine })
          .first(where: { $0 < 1 })
        {
          problems.append("\(at): region.startLine must be >= 1, got \(line)")
        }
      }
    }
    return problems
  }

  // Foundation's URL(string:) percent-encodes bad input instead of failing, so check characters directly.
  private static func isValidURIReference(_ uri: String) -> Bool {
    !uri.isEmpty
      && !uri.unicodeScalars.contains {
        $0.value <= 0x20 || $0.value == 0x7F || "\\<>\"{}|^`".unicodeScalars.contains($0)
      }
  }
}
