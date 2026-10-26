import CycloneDXKit
import Foundation
import SARIFKit
import Testing

@testable import IPAScannerCore

private func sampleReport() throws -> ScanReport {
  var report = try Fixtures.report {
    $0.infoPlist["NSAppTransportSecurity"] = ["NSAllowsArbitraryLoads": true]
    $0.infoPlist["CFBundleURLTypes"] = [["CFBundleURLSchemes": ["demo"]]]
    $0.infoPlist["UIFileSharingEnabled"] = true
  }
  report.components = [Fixtures.framework(version: "5.9.0"), Fixtures.framework(version: nil)]
  report.components[1].path = "Payload/Demo.app/Frameworks/Other.framework"
  return report
}

@Test func writesAllFormatsWithSafePermissions() throws {
  let dir = try Fixtures.tempDirectory().appendingPathComponent("out")
  let urls = try writeReports(try sampleReport(), formats: ReportFormat.allCases, to: dir)
  #expect(
    urls.map(\.lastPathComponent) == [
      "report.json", "report.html", "report.sarif", "sbom.cdx.json",
    ])
  for url in urls {
    let perms =
      try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int
    #expect(perms == 0o600)
  }
  let dirPerms =
    try FileManager.default.attributesOfItem(atPath: dir.path)[.posixPermissions] as? Int
  #expect(dirPerms == 0o700)
}

@Test func refusesSymlinkedOutput() throws {
  let root = try Fixtures.tempDirectory()
  let target = root.appendingPathComponent("target")
  try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true)
  let linkedDir = root.appendingPathComponent("linkdir")
  try FileManager.default.createSymbolicLink(at: linkedDir, withDestinationURL: target)
  #expect(throws: ScanError.self) {
    try writeReports(try sampleReport(), formats: [.json], to: linkedDir)
  }

  let dir = root.appendingPathComponent("real")
  try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
  try FileManager.default.createSymbolicLink(
    at: dir.appendingPathComponent("report.json"),
    withDestinationURL: target.appendingPathComponent("x"))
  #expect(throws: ScanError.self) {
    try writeReports(try sampleReport(), formats: [.json], to: dir)
  }
  #expect(!FileManager.default.fileExists(atPath: target.appendingPathComponent("x").path))
}

@Test func jsonRoundTrips() throws {
  let report = try sampleReport()
  let data = try report.jsonData()
  #expect(try ScanReport.decode(data).jsonData() == data)
}

@Test func htmlEscapesDynamicStrings() throws {
  let report = try Fixtures.report {
    $0.infoPlist["CFBundleIdentifier"] = "com.<script>alert(1)</script>"
    $0.infoPlist["CFBundleURLTypes"] = [["CFBundleURLSchemes": ["<script>x</script>"]]]
  }
  let html = report.htmlReport()
  #expect(!html.contains("<script"))
  #expect(html.contains("&lt;script&gt;"))
  #expect(html.contains("default-src 'none'"))
}

@Test func htmlOnlyLinksHTTP() throws {
  var report = try sampleReport()
  report.findings[0].references = [
    "javascript:alert(1)", "https://example.com/a?b=1&c=2", "data:text/html,x",
  ]
  let html = report.htmlReport()
  #expect(!html.contains("href=\"javascript:"))
  #expect(!html.contains("href=\"data:"))
  #expect(html.contains("href=\"https://example.com/a?b=1&amp;c=2\""))
}

@Test func htmlStatesUntestedIsNotSafe() throws {
  #expect(try sampleReport().htmlReport().contains("Untested does not mean safe"))
}

@Test func sarifMapping() throws {
  var report = try sampleReport()
  report.findings.append(
    Finding(
      id: "X-NT", title: "Not tested thing", severity: .high, confidence: .low, status: .notTested,
      category: "c", description: "needs dynamic"))
  report.checks.append(
    CheckRecord(plugin: "p", check: "chk", method: "m", outcome: .notTested, reason: "why"))
  let log = report.sarifLog()
  #expect(log.validate().isEmpty)
  let run = log.runs[0]
  let ats = try #require(run.results.first { $0.ruleId == "IOS-ATS-001" })
  #expect(ats.level == .warning && ats.kind == .fail)
  #expect(ats.partialFingerprints?["ipaScanner/v1"] != nil)
  #expect(ats.locations?.first?.physicalLocation?.artifactLocation.uriBaseId == "IPAROOT")
  let scheme = try #require(run.results.first { $0.ruleId == "IOS-PLIST-001" })
  #expect(scheme.level == .note && scheme.kind == .informational)
  let sharing = try #require(run.results.first { $0.ruleId == "IOS-PLIST-002" })
  #expect(sharing.kind == .review && sharing.level == .note)
  #expect(!run.results.contains { $0.ruleId == "X-NT" })
  let notes = run.invocations?.first?.toolExecutionNotifications?.map(\.message.text) ?? []
  #expect(notes.contains { $0.contains("Not tested thing") })
  #expect(notes.contains { $0.contains("chk") })
  let rule = try #require(run.tool.driver.rules.first { $0.id == "IOS-ATS-001" })
  #expect(rule.properties?["security-severity"] == .string("5.5"))
}

@Test func cycloneDXComponents() throws {
  let bom = try sampleReport().cycloneDXBOM()
  #expect(bom.validate().isEmpty)
  let comps = try #require(bom.components)
  #expect(comps.count == 2)
  #expect(comps[0].version == "5.9.0" && comps[0].type == .framework)
  #expect(comps[1].version == nil)
  #expect(comps[0].bomRef == "component:Payload/Demo.app/Frameworks/Alamofire.framework")
  #expect(bom.dependencies?.first?.dependsOn?.count == 2)
  let json = String(decoding: try bom.jsonData(), as: UTF8.self)
  #expect(json.contains("ipa-scanner:team_identifier"))
}

@Test func baselineNewUnchangedResolved() throws {
  let old = try Fixtures.report {
    $0.infoPlist["NSAppTransportSecurity"] = ["NSAllowsArbitraryLoads": true]
  }
  var current = try Fixtures.report {
    $0.infoPlist["NSAppTransportSecurity"] = ["NSAllowsArbitraryLoads": true]
    $0.infoPlist["UIFileSharingEnabled"] = true
  }
  current.applyBaseline(old, file: "old.json")
  #expect(current.baseline?.new == 1 && current.baseline?.unchanged == 1)
  #expect(current.findings.first { $0.id == "IOS-ATS-001" }?.baselineState == "unchanged")
  // Only the new low finding counts; the unchanged medium one is ignored.
  #expect(current.gatingFindings(atLeast: .low).map(\.id) == ["IOS-PLIST-002"])
  #expect(current.gatingFindings(atLeast: .medium).isEmpty)

  var shrunk = old
  shrunk.applyBaseline(current, file: "cur.json")
  #expect(shrunk.baseline?.resolved.count == 1)
}

/// CI generates reports for schema validation: `IPA_SCANNER_SAMPLE_OUT=dir swift test --filter Sample`.
@Test(.enabled(if: ProcessInfo.processInfo.environment["IPA_SCANNER_SAMPLE_OUT"] != nil))
func writeSampleReportsForSchemaValidation() throws {
  let out = URL(fileURLWithPath: ProcessInfo.processInfo.environment["IPA_SCANNER_SAMPLE_OUT"]!)
  var report = try sampleReport()
  let plain = try Fixtures.report()
  report.applyBaseline(plain, file: "baseline.json")
  report.findings.append(
    Finding(
      id: "X-NT", title: "Not tested thing", severity: .high, confidence: .low, status: .notTested,
      category: "c", description: "needs dynamic"))
  let urls = try writeReports(report, formats: ReportFormat.allCases, to: out)
  #expect(urls.count == 4)
}

@Test func generatedReportsPassLosslessDecode() throws {
  let report = try sampleReport()
  let log = report.sarifLog()
  #expect(try SARIFLog.decode(log.jsonData()) == log)
  let bom = try report.cycloneDXBOM()
  #expect(try BOM.decode(bom.jsonData()) == bom)
}
