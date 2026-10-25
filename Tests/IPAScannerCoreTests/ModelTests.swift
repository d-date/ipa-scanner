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

@Test func strayAppFileDoesNotBlockScan() throws {
  var b = IPABuilder()
  b.extraEntries = [.init(path: "Payload/Decoy.app", data: Data("x".utf8))]
  let report = try Scanner().scan(ipa: try b.write())
  #expect(report.app.path == "Payload/Demo.app")
}

@Test func rejectsNonDigitAppID() throws {
  let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  let acquirer = Acquirer(ipatool: Ipatool(executable: URL(fileURLWithPath: "/usr/bin/true")))
  for id in ["", "１２３", "12a", "-1"] {
    #expect(throws: ScanError.self) {
      _ = try acquirer.acquire(.appID(id), workDirectory: dir, purchase: false, fairplayModel: nil)
    }
  }
}

@Test func workDirectoryMustNotBeSymlink() throws {
  let base = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
  let link = base.appendingPathComponent("link")
  try FileManager.default.createSymbolicLink(at: link, withDestinationURL: base)
  #expect(throws: ScanError.self) { try Acquirer.preparePrivateDirectory(link) }
}
