import Foundation
import Testing

@testable import IPAScannerCore

@Test func severityOrdering() {
  #expect(Severity.high > Severity.medium)
}

@Test func scansMinimalIPA() throws {
  var b = IPABuilder()
  b.infoPlist["NSAppTransportSecurity"] = ["NSAllowsArbitraryLoads": true]
  b.add("Demo", Data("not a mach-o".utf8))
  let report = try Scanner().scan(ipa: try b.write())
  #expect(report.app.bundleID == "com.example.demo")
  #expect(report.findings.contains { $0.id == "IOS-ATS-001" && $0.status == .confirmed })
}
