import Foundation
import Testing

@testable import SARIFKit

private func sample() -> SARIFLog {
  let rule = ReportingDescriptor(
    id: "IPA001", name: "ATSDisabled", shortDescription: Message(text: "ATS disabled"),
    help: Message(text: "Enable ATS", markdown: "**Enable** ATS"),
    defaultConfiguration: .init(level: .warning))
  let result = Result(
    ruleId: "IPA001", ruleIndex: 0, level: .warning, kind: .fail,
    message: Message(text: "NSAllowsArbitraryLoads is true"),
    locations: [
      Location(
        physicalLocation: PhysicalLocation(
          artifactLocation: .init(uri: "Payload/App.app/Info.plist"), region: .init(startLine: 3)))
    ],
    partialFingerprints: ["primaryLocationLineHash": "abc"],
    properties: [
      "score": 7.5, "tags": ["security", "ats"], "nested": ["ok": true, "n": nil], "count": 3,
    ])
  return SARIFLog(runs: [
    Run(
      tool: Tool(
        driver: ToolComponent(name: "ipa-scanner", semanticVersion: "0.1.0", rules: [rule])),
      results: [result],
      invocations: [Invocation(executionSuccessful: true, exitCode: 0)])
  ])
}

@Suite struct SARIFKitTests {
  @Test func roundTrips() throws {
    let log = sample()
    let data = try log.jsonData()
    let decoded = try JSONDecoder().decode(SARIFLog.self, from: data)
    #expect(decoded == log)
    #expect(decoded.validate().isEmpty)
  }

  @Test func usesSarifKeyNames() throws {
    let json = String(decoding: try sample().jsonData(prettyPrinted: false), as: UTF8.self)
    #expect(json.contains("\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\""))
    #expect(json.contains("\"version\":\"2.1.0\""))
    #expect(json.contains("\"ruleId\":\"IPA001\""))
    #expect(json.contains("\"partialFingerprints\":{\"primaryLocationLineHash\":\"abc\"}"))
    #expect(json.contains("\"executionSuccessful\":true"))
    #expect(json.contains("\"kind\":\"fail\""))
    #expect(json.contains("\"startLine\":3"))
  }

  @Test func omitsNilOptionals() throws {
    let log = SARIFLog(runs: [
      Run(
        tool: Tool(driver: ToolComponent(name: "t")),
        results: [Result(ruleId: "X", message: Message(text: "m"))])
    ])
    let json = String(decoding: try log.jsonData(prettyPrinted: false), as: UTF8.self)
    for key in [
      "ruleIndex", "level", "kind", "locations", "partialFingerprints", "properties", "invocations",
      "artifacts", "originalUriBaseIds", "markdown", "version\":null",
    ] {
      #expect(!json.contains(key), "unexpected \(key)")
    }
    #expect(!json.contains("null"))
  }

  @Test func sortedKeysAreDeterministic() throws {
    #expect(try sample().jsonData() == sample().jsonData())
  }

  @Test func validateCatchesProblems() {
    var log = sample()
    log.runs[0].results[0].ruleId = "NOPE"
    #expect(log.validate().contains { $0.contains("NOPE") })

    log = sample()
    log.runs[0].results[0].ruleIndex = 5
    #expect(log.validate().contains { $0.contains("out of range") })

    log = sample()
    log.runs[0].tool.driver.rules.append(.init(id: "IPA002", shortDescription: Message(text: "x")))
    log.runs[0].results[0].ruleIndex = 1
    #expect(log.validate().contains { $0.contains("ruleIndex 1") })

    log = sample()
    log.version = "2.0.0"
    log.runs[0].results[0].message.text = ""
    log.runs[0].results[0].locations = [
      Location(physicalLocation: .init(artifactLocation: .init(uri: "a b\\c")))
    ]
    let problems = log.validate()
    #expect(problems.count == 3)
  }

  @Test func propertyBagHoldsArbitraryJSON() throws {
    let json = #"{"a":1,"b":1.5,"c":"s","d":[true,null],"e":{"f":{}}}"#
    let bag = try JSONDecoder().decode(PropertyBag.self, from: Data(json.utf8))
    #expect(bag["a"] == .int(1))
    #expect(bag["b"] == .double(1.5))
    #expect(bag["d"] == .array([.bool(true), .null]))
    #expect(bag["e"] == .object(["f": .object([:])]))
  }

  /// Opt-in: writes a sample document so it can be checked against the official JSON schema.
  @Test func writesSampleWhenRequested() throws {
    guard let dir = ProcessInfo.processInfo.environment["SAMPLE_OUT_DIR"] else { return }
    try sample().jsonData().write(
      to: URL(fileURLWithPath: dir).appendingPathComponent("sample.sarif"))
  }
}
