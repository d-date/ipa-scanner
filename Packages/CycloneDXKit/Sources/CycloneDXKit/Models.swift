import Foundation

public enum ComponentType: String, Codable, Sendable, Hashable {
  case application, framework, library, container, platform
  case operatingSystem = "operating-system"
  case device
  case deviceDriver = "device-driver"
  case firmware, file
  case machineLearningModel = "machine-learning-model"
  case data
  case cryptographicAsset = "cryptographic-asset"
}

public enum HashAlgorithm: String, Codable, Sendable, Hashable {
  case md5 = "MD5"
  case sha1 = "SHA-1"
  case sha256 = "SHA-256"
  case sha384 = "SHA-384"
  case sha512 = "SHA-512"
  case sha3x256 = "SHA3-256"
  case sha3x384 = "SHA3-384"
  case sha3x512 = "SHA3-512"
  case blake2b256 = "BLAKE2b-256"
  case blake2b384 = "BLAKE2b-384"
  case blake2b512 = "BLAKE2b-512"
  case blake3 = "BLAKE3"

  /// Expected number of hex characters in `content`.
  public var hexLength: Int {
    switch self {
    case .md5: 32
    case .sha1: 40
    case .sha256, .sha3x256, .blake2b256, .blake3: 64
    case .sha384, .sha3x384, .blake2b384: 96
    case .sha512, .sha3x512, .blake2b512: 128
    }
  }
}

public struct Hash: Codable, Sendable, Hashable {
  public var alg: HashAlgorithm
  public var content: String
  public init(alg: HashAlgorithm, content: String) {
    self.alg = alg
    self.content = content
  }
}

public struct License: Codable, Sendable, Hashable {
  public var id: String?
  public var name: String?
  public init(id: String? = nil, name: String? = nil) {
    self.id = id
    self.name = name
  }
}

public struct LicenseChoice: Codable, Sendable, Hashable {
  public var license: License
  public init(license: License) { self.license = license }
}

public struct Property: Codable, Sendable, Hashable {
  public var name: String
  public var value: String
  public init(name: String, value: String) {
    self.name = name
    self.value = value
  }
}

public enum IdentityField: String, Codable, Sendable, Hashable {
  case group, name, version, purl, cpe, omniborId, swhid, swid, hash
}

public enum Technique: String, Codable, Sendable, Hashable {
  case sourceCodeAnalysis = "source-code-analysis"
  case binaryAnalysis = "binary-analysis"
  case manifestAnalysis = "manifest-analysis"
  case astFingerprint = "ast-fingerprint"
  case hashComparison = "hash-comparison"
  case instrumentation
  case dynamicAnalysis = "dynamic-analysis"
  case filename
  case attestation
  case other
}

public struct Method: Codable, Sendable, Hashable {
  public var technique: Technique
  public var confidence: Double
  public var value: String?
  public init(technique: Technique, confidence: Double, value: String? = nil) {
    self.technique = technique
    self.confidence = confidence
    self.value = value
  }
}

public struct Identity: Codable, Sendable, Hashable {
  public var field: IdentityField
  public var confidence: Double?
  public var methods: [Method]?
  public init(field: IdentityField, confidence: Double? = nil, methods: [Method]? = nil) {
    self.field = field
    self.confidence = confidence
    self.methods = methods
  }
}

public struct Evidence: Codable, Sendable, Hashable {
  /// An array since CycloneDX 1.6 (a single object in 1.5).
  public var identity: [Identity]?
  public init(identity: [Identity]? = nil) { self.identity = identity }
}

public struct Component: Codable, Sendable, Hashable {
  public var type: ComponentType
  public var bomRef: String?
  public var name: String
  public var version: String?
  public var group: String?
  public var description: String?
  public var purl: String?
  public var hashes: [Hash]?
  public var licenses: [LicenseChoice]?
  public var properties: [Property]?
  public var evidence: Evidence?

  enum CodingKeys: String, CodingKey {
    case type
    case bomRef = "bom-ref"
    case name, version, group, description, purl, hashes, licenses, properties, evidence
  }

  public init(
    type: ComponentType, bomRef: String? = nil, name: String, version: String? = nil,
    group: String? = nil,
    description: String? = nil, purl: String? = nil, hashes: [Hash]? = nil,
    licenses: [LicenseChoice]? = nil,
    properties: [Property]? = nil, evidence: Evidence? = nil
  ) {
    self.type = type
    self.bomRef = bomRef
    self.name = name
    self.version = version
    self.group = group
    self.description = description
    self.purl = purl
    self.hashes = hashes
    self.licenses = licenses
    self.properties = properties
    self.evidence = evidence
  }
}

public struct Tools: Codable, Sendable, Hashable {
  public var components: [Component]
  public init(components: [Component]) { self.components = components }
}

public struct Metadata: Codable, Sendable, Hashable {
  /// ISO 8601 date-time string.
  public var timestamp: String?
  public var tools: Tools?
  public var component: Component?
  public var properties: [Property]?
  public init(
    timestamp: String? = BOM.timestamp(), tools: Tools? = nil, component: Component? = nil,
    properties: [Property]? = nil
  ) {
    self.timestamp = timestamp
    self.tools = tools
    self.component = component
    self.properties = properties
  }
}

public struct Dependency: Codable, Sendable, Hashable {
  public var ref: String
  public var dependsOn: [String]?
  public init(ref: String, dependsOn: [String]? = nil) {
    self.ref = ref
    self.dependsOn = dependsOn
  }
}

public struct BOM: Codable, Sendable, Hashable {
  public static let format = "CycloneDX"
  public static let specification = "1.6"

  public var bomFormat: String
  public var specVersion: String
  public var serialNumber: String
  public var version: Int
  public var metadata: Metadata?
  public var components: [Component]?
  public var dependencies: [Dependency]?

  public init(
    serialNumber: String = BOM.newSerialNumber(), version: Int = 1, metadata: Metadata? = nil,
    components: [Component]? = nil, dependencies: [Dependency]? = nil
  ) {
    self.bomFormat = Self.format
    self.specVersion = Self.specification
    self.serialNumber = serialNumber
    self.version = version
    self.metadata = metadata
    self.components = components
    self.dependencies = dependencies
  }

  public static func newSerialNumber() -> String { "urn:uuid:" + UUID().uuidString.lowercased() }

  public static func timestamp(_ date: Date = Date()) -> String {
    ISO8601DateFormatter().string(from: date)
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
    if bomFormat != Self.format {
      problems.append("bomFormat must be \(Self.format), got \"\(bomFormat)\"")
    }
    if specVersion != Self.specification {
      problems.append("specVersion must be \(Self.specification), got \"\(specVersion)\"")
    }
    if !Self.isValidSerialNumber(serialNumber) {
      problems.append("serialNumber must be urn:uuid:<lowercase UUID>, got \"\(serialNumber)\"")
    }
    if version < 1 { problems.append("version must be >= 1, got \(version)") }

    var all: [(String, Component)] = (components ?? []).enumerated().map {
      ("components[\($0.offset)]", $0.element)
    }
    if let c = metadata?.component { all.append(("metadata.component", c)) }
    for (i, c) in (metadata?.tools?.components ?? []).enumerated() {
      all.append(("metadata.tools.components[\(i)]", c))
    }

    var refs = Set<String>()
    for (at, c) in all {
      if c.name.isEmpty { problems.append("\(at): name must not be empty") }
      if let ref = c.bomRef {
        if ref.isEmpty {
          problems.append("\(at): bom-ref must not be empty")
        } else if !refs.insert(ref).inserted {
          problems.append("\(at): duplicate bom-ref \"\(ref)\"")
        }
      }
      for (h, hash) in (c.hashes ?? []).enumerated() {
        let isHex = hash.content.utf8.allSatisfy {
          ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) || ($0 >= 0x41 && $0 <= 0x46)
        }
        if hash.content.count != hash.alg.hexLength || !isHex {
          problems.append(
            "\(at).hashes[\(h)]: \(hash.alg.rawValue) content must be \(hash.alg.hexLength) hex characters"
          )
        }
      }
      for (l, choice) in (c.licenses ?? []).enumerated()
      where (choice.license.id == nil) == (choice.license.name == nil) {
        problems.append(
          "\(at).licenses[\(l)]: exactly one of license.id or license.name is required")
      }
      for (n, identity) in (c.evidence?.identity ?? []).enumerated() {
        if let v = identity.confidence, !(0...1).contains(v) {
          problems.append("\(at).evidence.identity[\(n)]: confidence \(v) is outside 0...1")
        }
        for (m, method) in (identity.methods ?? []).enumerated()
        where !(0...1).contains(method.confidence) {
          problems.append(
            "\(at).evidence.identity[\(n)].methods[\(m)]: confidence \(method.confidence) is outside 0...1"
          )
        }
      }
    }
    for (d, dep) in (dependencies ?? []).enumerated() {
      if !refs.contains(dep.ref) {
        problems.append("dependencies[\(d)]: ref \"\(dep.ref)\" does not match any bom-ref")
      }
      for target in dep.dependsOn ?? [] where !refs.contains(target) {
        problems.append("dependencies[\(d)]: dependsOn \"\(target)\" does not match any bom-ref")
      }
    }
    return problems
  }

  private static func isValidSerialNumber(_ s: String) -> Bool {
    guard s.hasPrefix("urn:uuid:") else { return false }
    let uuid = String(s.dropFirst("urn:uuid:".count))
    return UUID(uuidString: uuid) != nil && uuid == uuid.lowercased()
  }
}
