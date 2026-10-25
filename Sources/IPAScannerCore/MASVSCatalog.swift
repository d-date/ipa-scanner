import Foundation

public struct MASTGTest: Sendable, Hashable, Codable {
  public var id: String
  public var category: String
  public var title: String
  /// MASTG `type` front matter, e.g. ["static", "code"] or ["dynamic", "hooks"].
  public var types: [String]
  public var requiresDynamicAnalysis: Bool { !types.contains("static") }
}

/// OWASP MASVS v2 categories and the MASTG v2 iOS tests they contain.
public enum MASVSCatalog {
  public static let categories = [
    "MASVS-STORAGE", "MASVS-CRYPTO", "MASVS-AUTH", "MASVS-NETWORK",
    "MASVS-PLATFORM", "MASVS-CODE", "MASVS-RESILIENCE", "MASVS-PRIVACY",
  ]

  public static func test(_ id: String) -> MASTGTest? { iosTests.first { $0.id == id } }
}

/// Coverage of one MASTG test in this scan. There is deliberately no "pass" state.
public struct MASTGCoverage: Codable, Sendable, Hashable {
  public enum State: String, Codable, Sendable {
    /// A check ran on its full input; see `findings` for results.
    case tested
    /// A check ran on part of the input (e.g. encrypted code skipped).
    case partiallyTested = "partially_tested"
    /// A check exists but its preconditions were missing.
    case notTested = "not_tested"
    /// The MASTG test needs a running app; out of scope for a static scanner.
    case requiresDynamicAnalysis = "requires_dynamic_analysis"
    /// Static test that this scanner does not implement yet.
    case notImplemented = "not_implemented"
  }

  public var test: MASTGTest
  public var state: State
  public var checks: [String]
  public var findingIDs: [String]

  enum CodingKeys: String, CodingKey {
    case test, state, checks
    case findingIDs = "finding_ids"
  }

  static func build(checks: [CheckRecord], findings: [Finding]) -> [MASTGCoverage] {
    MASVSCatalog.iosTests.map { test in
      let related = checks.filter { $0.mastg.contains(test.id) }
      let ids = Array(Set(findings.filter { $0.mastg.contains(test.id) }.map(\.id))).sorted()
      let state: State
      if related.isEmpty {
        state = test.requiresDynamicAnalysis ? .requiresDynamicAnalysis : .notImplemented
      } else if related.allSatisfy({ $0.outcome == .completed || $0.outcome == .notApplicable }) {
        state = .tested
      } else if related.contains(where: { $0.outcome == .completed || $0.outcome == .partial }) {
        state = .partiallyTested
      } else {
        state = .notTested
      }
      return MASTGCoverage(
        test: test, state: state, checks: Array(Set(related.map(\.check))).sorted(), findingIDs: ids
      )
    }
  }
}
