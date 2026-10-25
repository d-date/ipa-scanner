import Foundation
import Testing

@testable import CycloneDXKit

private let sha256 = String(repeating: "ab", count: 32)

private func sample() -> BOM {
  let lib = Component(
    type: .library, bomRef: "pkg:swift/Alamofire@5.9.0", name: "Alamofire", version: "5.9.0",
    group: "Alamofire",
    description: "HTTP", purl: "pkg:swift/Alamofire@5.9.0",
    hashes: [Hash(alg: .sha256, content: sha256)],
    licenses: [LicenseChoice(license: License(id: "MIT"))],
    properties: [Property(name: "ipa:path", value: "Frameworks/A.framework")],
    evidence: Evidence(identity: [
      Identity(
        field: .purl, confidence: 0.8,
        methods: [
          Method(technique: .binaryAnalysis, confidence: 0.8, value: "strings"),
          Method(technique: .manifestAnalysis, confidence: 1),
        ])
    ]))
  let app = Component(type: .application, bomRef: "app", name: "Demo", version: "1.0")
  return BOM(
    metadata: Metadata(
      tools: Tools(components: [Component(type: .application, name: "ipa-scanner")]), component: app
    ),
    components: [lib],
    dependencies: [
      Dependency(ref: "app", dependsOn: ["pkg:swift/Alamofire@5.9.0"]),
      Dependency(ref: "pkg:swift/Alamofire@5.9.0"),
    ])
}

@Suite struct CycloneDXKitTests {
  @Test func roundTrips() throws {
    let bom = sample()
    let decoded = try JSONDecoder().decode(BOM.self, from: try bom.jsonData())
    #expect(decoded == bom)
    #expect(decoded.validate().isEmpty, "\(decoded.validate())")
  }

  @Test func usesCycloneDXKeyNames() throws {
    let json = String(decoding: try sample().jsonData(prettyPrinted: false), as: UTF8.self)
    for key in [
      "\"bomFormat\":\"CycloneDX\"", "\"specVersion\":\"1.6\"", "\"serialNumber\":\"urn:uuid:",
      "\"bom-ref\":\"app\"", "\"dependsOn\":[", "\"technique\":\"binary-analysis\"",
      "\"evidence\":{\"identity\":[{",
    ] {
      #expect(json.contains(key), "missing \(key)")
    }
    #expect(!json.contains("bomRef"))
  }

  @Test func serialNumberIsLowercaseUUID() {
    let s = BOM().serialNumber
    #expect(s.hasPrefix("urn:uuid:") && s == s.lowercased())
  }

  @Test func omitsNilOptionals() throws {
    let bom = BOM(components: [Component(type: .file, name: "x")])
    let json = String(decoding: try bom.jsonData(prettyPrinted: false), as: UTF8.self)
    for key in [
      "metadata", "dependencies", "bom-ref", "version\":null", "hashes", "licenses", "evidence",
      "purl", "null",
    ] {
      #expect(!json.contains(key), "unexpected \(key)")
    }
  }

  @Test func validateCatchesDuplicateBomRef() {
    var bom = sample()
    bom.components?.append(Component(type: .library, bomRef: "app", name: "dup"))
    #expect(bom.validate().contains { $0.contains("duplicate bom-ref \"app\"") })
  }

  @Test func validateCatchesOtherProblems() {
    var bom = sample()
    bom.dependencies = [Dependency(ref: "ghost", dependsOn: ["app", "ghost2"])]
    bom.components?[0].hashes = [
      Hash(alg: .sha256, content: "abc"),
      Hash(alg: .md5, content: String(repeating: "z", count: 32)),
    ]
    bom.components?[0].evidence?.identity?[0].confidence = 1.5
    bom.components?[0].evidence?.identity?[0].methods?[0].confidence = -0.1
    bom.serialNumber = "urn:uuid:NOPE"
    bom.version = 0
    let problems = bom.validate()
    #expect(problems.count == 8, "\(problems)")
  }

  /// Opt-in: writes a sample document so it can be checked against the official JSON schema.
  @Test func writesSampleWhenRequested() throws {
    guard let dir = ProcessInfo.processInfo.environment["SAMPLE_OUT_DIR"] else { return }
    try sample().jsonData().write(
      to: URL(fileURLWithPath: dir).appendingPathComponent("sample.cdx.json"))
  }
}
