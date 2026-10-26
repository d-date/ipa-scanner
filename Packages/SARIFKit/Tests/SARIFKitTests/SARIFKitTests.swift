import Foundation
import Testing

@testable import SARIFKit

private func sample() -> SARIFLog {
  let rule = ReportingDescriptor(
    id: "IPA001", name: "ATSDisabled", shortDescription: Message(text: "ATS disabled"),
    help: Message(text: "Enable ATS", markdown: "**Enable** ATS"),
    defaultConfiguration: .init(level: .warning))
  let result = SARIFResult(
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
        driver: ToolComponent(name: "example-scanner", semanticVersion: "0.1.0", rules: [rule])),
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
        results: [SARIFResult(ruleId: "X", message: Message(text: "m"))])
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

  @Test func doesNotShadowStandardTypes() {
    // Compiles only while `Result` / `Notification` still mean the stdlib / Foundation types.
    let ok: Result<Int, any Error> = .success(1)
    let note = Notification(name: Notification.Name("x"))
    #expect((try? ok.get()) == 1 && note.name.rawValue == "x")
  }

  @Test func modelsAreHashableAndEncodeSameJSON() throws {
    let result = SARIFResult(ruleId: "X", message: Message(text: "m"))
    #expect(Set([result, result]).count == 1)
    let json = String(decoding: try JSONEncoder().encode(result), as: UTF8.self)
    #expect(json.contains("\"ruleId\":\"X\""))
  }

  private func logWith(_ mutate: (inout SARIFLog) -> Void) -> [String] {
    var log = sample()
    mutate(&log)
    return log.validate()
  }

  @Test func decodeAcceptsOwnOutput() throws {
    let log = sample()
    #expect(try SARIFLog.decode(log.jsonData()) == log)
  }

  @Test func decodeRejectsUnsupportedMembers() throws {
    let json = """
      {"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[
      {"ruleId":"X","message":{"text":"m"},"suppressions":[{"kind":"external","status":"accepted"}]}]}]}
      """
    let data = Data(json.utf8)
    #expect(throws: SARIFDecodingError.unsupportedMember("$.runs[0].results[0].suppressions")) {
      try SARIFLog.decode(data)
    }
    let log = try SARIFLog.decode(data, allowUnsupportedMembers: true)
    #expect(log.runs[0].results[0].ruleId == "X")
  }

  // Regression: the lossless check once built a path string per array element, which made a
  // long key over a large array quadratic.
  @Test(.timeLimit(.minutes(1))) func losslessCheckIsLinearForLongKeysAndLargeArrays() throws {
    let key = String(repeating: "k", count: 200_000)
    let array = Array(repeating: "0", count: 200_000).joined(separator: ",")
    let json =
      #"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"properties":{""#
      + key + #"":["# + array + "]}}]}"
    let log = try SARIFLog.decode(Data(json.utf8))
    #expect(log.runs.count == 1)
  }

  @Test(.timeLimit(.minutes(1))) func clippingIsIndependentOfInputLength() {
    let rule = ReportingDescriptor(
      id: String(repeating: "r", count: 1_000_000), shortDescription: Message(text: "s"))
    let results = (0..<20_000).map { _ in
      SARIFResult(ruleId: "x", ruleIndex: 0, level: .warning, message: Message(text: "m"))
    }
    let log = SARIFLog(
      runs: [Run(tool: Tool(driver: ToolComponent(name: "t", rules: [rule])), results: results)])
    #expect(log.validate().count == 20_000)
  }

  @Test(.timeLimit(.minutes(1))) func ruleIDComparisonDoesNotRenormalizePerResult() {
    let id = "e" + String(repeating: "\u{0315}", count: 400_000) + "\u{0300}"
    let rule = ReportingDescriptor(id: id, shortDescription: Message(text: "s"))
    let results = (0..<20_000).map { _ in
      SARIFResult(ruleId: "\u{00E8}", ruleIndex: 0, level: .warning, message: Message(text: "m"))
    }
    let log = SARIFLog(
      runs: [Run(tool: Tool(driver: ToolComponent(name: "t", rules: [rule])), results: results)])
    #expect(log.validate().count == 20_000)
  }

  @Test func diagnosticsClipCombiningMarkStrings() {
    let id = "r" + String(repeating: "\u{0301}", count: 100_000)
    let rule = ReportingDescriptor(id: id, shortDescription: Message(text: "s"))
    let result = SARIFResult(
      ruleId: "x", ruleIndex: 0, level: .warning, message: Message(text: "m"))
    let log = SARIFLog(
      runs: [Run(tool: Tool(driver: ToolComponent(name: "t", rules: [rule])), results: [result])])
    #expect(log.validate().allSatisfy { $0.utf8.count < 600 })
  }

  @Test func diagnosticsClipLongInputStrings() {
    let longID = String(repeating: "r", count: 256 * 1024)
    let rule = ReportingDescriptor(id: longID, shortDescription: Message(text: "s"))
    let results = (0..<2_000).map { _ in
      SARIFResult(ruleId: "x", ruleIndex: 0, level: .warning, message: Message(text: "m"))
    }
    let log = SARIFLog(
      runs: [Run(tool: Tool(driver: ToolComponent(name: "t", rules: [rule])), results: results)])
    let problems = log.validate()
    #expect(problems.count == 2_000)
    #expect(problems.allSatisfy { $0.utf8.count < 400 })
  }

  @Test func decodeEnforcesMaxBytes() {
    let data = Data(#"{"version":"2.1.0","runs":[]}"#.utf8)
    #expect(throws: SARIFDecodingError.inputTooLarge(data.count)) {
      try SARIFLog.decode(data, maxBytes: 10)
    }
  }

  @Test func decodesMinimalValidDocument() throws {
    let log = try SARIFLog.decode(Data(#"{"version":"2.1.0","runs":[]}"#.utf8))
    #expect(log.runs.isEmpty && log.schema == SARIFLog.schemaURI)
    let run = try SARIFLog.decode(
      Data(#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}}}]}"#.utf8)
    ).runs[0]
    #expect(run.results.isEmpty && run.tool.driver.rules.isEmpty)
  }

  @Test func hugeIntegersLoseExactness() throws {
    let bag = try JSONDecoder().decode(
      PropertyBag.self, from: Data(#"{"n":9223372036854775809}"#.utf8))
    guard case .double(let d) = bag["n"] else {
      Issue.record("expected .double, got \(String(describing: bag["n"]))")
      return
    }
    #expect(d == 9_223_372_036_854_775_808.0)
  }

  @Test func validateChecksNumericBounds() {
    let p = logWith {
      $0.runs[0].results[0].locations = [
        Location(
          physicalLocation: .init(
            artifactLocation: .init(uri: "a"),
            region: Region(startColumn: 0, endLine: -1, endColumn: 0)))
      ]
      $0.runs[0].artifacts = [Artifact(length: -2)]
    }
    #expect(p.contains { $0.contains("startColumn must be >= 1") })
    #expect(p.contains { $0.contains("endLine must be >= 1") })
    #expect(p.contains { $0.contains("endColumn must be >= 1") })
    #expect(p.contains { $0.contains("length must be >= -1") })
    let order = logWith {
      $0.runs[0].results[0].locations = [
        Location(
          physicalLocation: .init(
            artifactLocation: .init(uri: "a"),
            region: Region(startLine: 5, startColumn: 9, endLine: 5, endColumn: 2)))
      ]
    }
    #expect(order.contains { $0.contains("endColumn 2 is before") })
    let lines = logWith {
      $0.runs[0].results[0].locations = [
        Location(
          physicalLocation: .init(
            artifactLocation: .init(uri: "a"), region: Region(startLine: 5, endLine: 4)))
      ]
    }
    #expect(lines.contains { $0.contains("endLine 4 is before") })
    let edge = logWith { $0.runs[0].artifacts = [Artifact(length: -1)] }
    #expect(edge.isEmpty)
  }

  @Test func validateChecksEveryURIField() {
    for bad in ["file%ZZ", "file%", "a%4"] {
      #expect(
        logWith {
          $0.runs[0].results[0].locations = [
            Location(physicalLocation: .init(artifactLocation: .init(uri: bad)))
          ]
        }.count == 1, "\(bad)")
    }
    let ok = logWith {
      $0.runs[0].results[0].locations?[0].physicalLocation?.artifactLocation.uri = "a%20b"
    }
    #expect(ok.isEmpty)
    let p = logWith {
      $0.runs[0].artifacts = [Artifact(location: .init(uri: "x y"))]
      $0.runs[0].originalUriBaseIds = ["ROOT": .init(uri: "file:///%ZZ/")]
      $0.runs[0].tool.driver.informationUri = "http://a b"
      $0.runs[0].tool.driver.rules[0].helpUri = "bad%"
    }
    #expect(p.count == 4, "\(p)")
  }

  @Test func validateChecksEmptyDescriptions() {
    let p = logWith {
      $0.runs[0].tool.driver.rules[0].shortDescription?.text = ""
      $0.runs[0].tool.driver.rules[0].help = Message(text: "")
      $0.runs[0].invocations = [
        Invocation(
          executionSuccessful: true,
          toolExecutionNotifications: [SARIFNotification(message: Message(text: ""))])
      ]
    }
    #expect(p.count == 3, "\(p)")
  }

  // MARK: round 2

  private func decodeError(_ json: String) -> SARIFDecodingError? {
    do {
      _ = try SARIFLog.decode(Data(json.utf8))
      return nil
    } catch { return error as? SARIFDecodingError }
  }

  private func wrap(_ result: String) -> String {
    #"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[\#(result)]}]}"#
  }

  @Test func strictDecodeRejectsDuplicateMembers() {
    let dup = wrap(#"{"ruleId":"X","level":"error","level":"none","message":{"text":"m"}}"#)
    #expect(decodeError(dup) == .duplicateMember("$.runs[0].results[0].level"))
    // Escaped spelling of the same name is the same scalar sequence.
    let escaped = wrap(#"{"level":"error","\u006cevel":"none","message":{"text":"m"}}"#)
    #expect(decodeError(escaped) == .duplicateMember("$.runs[0].results[0].level"))
  }

  @Test func strictDecodeRejectsCanonicallyEquivalentMembers() {
    let json = wrap(
      "{\"message\":{\"text\":\"m\"},\"properties\":{\"\u{E9}\":1,\"e\u{301}\":2}}")
    #expect(decodeError(json) == .ambiguousMember("$.runs[0].results[0].properties.e\u{301}"))
  }

  @Test func strictDecodeRejectsInexactNumbers() {
    let big = wrap(#"{"message":{"text":"m"},"properties":{"n":9223372036854775809}}"#)
    #expect(decodeError(big) == .inexactNumber("$.runs[0].results[0].properties.n"))
    let max = wrap(#"{"message":{"text":"m"},"properties":{"n":9223372036854775807}}"#)
    #expect(decodeError(max) == nil)
    let inf = wrap(#"{"message":{"text":"m"},"properties":{"n":1e999}}"#)
    #expect(decodeError(inf) == .inexactNumber("$.runs[0].results[0].properties.n"))
  }

  @Test func strictDecodeBoundsDepthAndRejectsBadJSON() {
    let deep = String(repeating: "[", count: 300) + String(repeating: "]", count: 300)
    #expect(decodeError(deep) == .tooDeep)
    #expect(throws: DecodingError.self) { try SARIFLog.decode(Data(#"{"version":"2.1.0",}"#.utf8)) }
    #expect(throws: DecodingError.self) {
      try SARIFLog.decode(Data(#"{"version":"2.1.0","runs":[]} x"#.utf8))
    }
  }

  @Test func decodesValidButSparseDocuments() throws {
    let nullRuns = try SARIFLog.decode(Data(#"{"version":"2.1.0","runs":null}"#.utf8))
    #expect(nullRuns.runs.isEmpty)
    #expect(
      String(decoding: try nullRuns.jsonData(prettyPrinted: false), as: UTF8.self).contains(
        "\"runs\":[]"))
    let rules = try SARIFLog.decode(
      Data(
        #"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t","rules":[{"id":"X"}]}}}]}"#.utf8)
    )
    #expect(rules.runs[0].tool.driver.rules[0].shortDescription == nil)
    let noRuleId = try SARIFLog.decode(Data(wrap(#"{"message":{"text":"m"}}"#).utf8))
    #expect(noRuleId.runs[0].results[0].ruleId == nil)
    #expect(noRuleId.validate().isEmpty)
    let json = String(decoding: try noRuleId.jsonData(prettyPrinted: false), as: UTF8.self)
    #expect(!json.contains("ruleId"))
  }

  @Test func ruleIndexSemantics() {
    #expect(logWith { $0.runs[0].results[0].ruleIndex = -1 }.isEmpty)
    #expect(
      logWith { $0.runs[0].results[0].ruleIndex = -2 }.contains { $0.contains("out of range") })
    // Unknown ruleId without an index is not an error; neither is a missing rule list.
    #expect(
      logWith {
        $0.runs[0].results[0].ruleId = "NOPE"
        $0.runs[0].results[0].ruleIndex = nil
      }.isEmpty)
    #expect(
      logWith {
        $0.runs[0].tool.driver.rules = []
        $0.runs[0].results[0].ruleIndex = nil
      }.isEmpty)
    #expect(logWith { $0.runs[0].results[0].ruleId = nil }.isEmpty)
  }

  @Test func uriReferenceFollowsRFC3986() {
    func ok(_ uri: String) -> Bool {
      logWith { $0.runs[0].results[0].locations?[0].physicalLocation?.artifactLocation.uri = uri }
        .isEmpty
    }
    for good in [
      "a/b.txt", "./a:b", "/abs/path", "file:///tmp/x", "https://u@h.example:8080/p?q=1#f",
      "http://[::1]:80/", "urn:isbn:0451450523", "//host/p", "a%20b", "?q", "#f", "ipa:///",
    ] {
      #expect(ok(good), "\(good)")
    }
    for bad in [
      "1:x", ":x", "a:b c", "a:b/c d", "a b", "x%zz", "p/[x]", "http://h:80x/", "http://[zz]/",
      "http://a@b@c/", "a#b#c", "caf\u{E9}", "", "a:b#%", "//h/p?q#[",
    ] {
      #expect(!ok(bad), "\(bad)")
    }
    #expect(!logWith { $0.schema = "not a uri" }.isEmpty)
    #expect(!logWith { $0.schema = "/relative/schema.json" }.isEmpty)
    #expect(logWith { $0.schema = "https://json.schemastore.org/sarif-2.1.0.json#" }.isEmpty)
  }

  /// Opt-in: writes a sample document so it can be checked against the official JSON schema.
  @Test func writesSampleWhenRequested() throws {
    guard let dir = ProcessInfo.processInfo.environment["SAMPLE_OUT_DIR"] else { return }
    try sample().jsonData().write(
      to: URL(fileURLWithPath: dir).appendingPathComponent("sample.sarif"))
  }
}
