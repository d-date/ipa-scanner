import Foundation
import Testing

@testable import IPAScannerCore

@Test func exitCodeMapping() throws {
  let clean = try Fixtures.report()
  let risky = try Fixtures.report {
    $0.infoPlist["NSAppTransportSecurity"] = ["NSAllowsArbitraryLoads": true]
  }
  struct Boom: Error {}
  #expect(scanExitCode(.success(clean), failOn: .high) == 0)
  #expect(scanExitCode(.success(risky), failOn: .high) == 0)  // medium < high
  #expect(scanExitCode(.success(risky), failOn: .medium) == 2)
  #expect(scanExitCode(.success(risky), failOn: .none) == 0)
  #expect(scanExitCode(.failure(Boom()), failOn: .none) == 1)
}

@Test func reportFormatParsing() throws {
  #expect(try ReportFormat.parse("json, html") == [.json, .html])
  #expect(throws: ScanError.self) { try ReportFormat.parse("json,pdf") }
  #expect(FailThreshold(rawValue: "none")?.severity == nil)
  #expect(FailThreshold(rawValue: "info")?.severity == .info)
}
