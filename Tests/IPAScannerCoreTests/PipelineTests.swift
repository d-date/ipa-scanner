import Foundation
import SafeUnzip
import Testing
import ZipFixtures

@testable import IPAScannerCore

private func scan(_ b: IPABuilder, limits: ExtractionLimits = .default) throws -> ScanReport {
  try Scanner().scan(ipa: try b.write(), limits: limits)
}

@Test func normalIPAScans() throws {
  let report = try scan(IPABuilder())
  #expect(report.app.bundleID == "com.example.demo")
}

@Test func corruptIPAThrowsScanError() throws {
  let dir = try Fixtures.tempDirectory()
  let url = dir.appendingPathComponent("bad.ipa")
  try Data((0..<2048).map { _ in UInt8.random(in: 0...255) }).write(to: url)
  #expect(throws: ScanError.self) { try Scanner().scan(ipa: url) }
}

@Test func zipSlipIsAnArchiveError() throws {
  var b = IPABuilder()
  b.extraEntries = [ZipFixture.Entry(path: "../evil", data: Data("x".utf8))]
  #expect {
    try scan(b)
  } throws: {
    if case ScanError.archive = $0 { true } else { false }
  }
}

@Test func zipBombLimitsAreEnforced() throws {
  var b = IPABuilder()
  b.add("big.bin", Data(repeating: 0, count: 4096))
  #expect(throws: ScanError.self) {
    try scan(b, limits: ExtractionLimits(maxEntryBytes: 100))
  }
}

private func ipaWithInfoPlist(_ plist: Data) throws -> URL {
  let zip = ZipFixture.storedZip([
    ZipFixture.Entry(path: "Payload/Demo.app/Info.plist", data: plist)
  ])
  let url = try Fixtures.tempDirectory().appendingPathComponent("x.ipa")
  try zip.write(to: url)
  return url
}

@Test func malformedInfoPlistIsRejected() throws {
  let garbage = try ipaWithInfoPlist(Data([0xFF, 0x00, 0x13, 0x37, 0xAB]))
  let array = try ipaWithInfoPlist(
    PropertyListSerialization.data(fromPropertyList: [1, 2], format: .xml, options: 0))
  for url in [garbage, array] {
    #expect {
      try Scanner().scan(ipa: url)
    } throws: {
      if case ScanError.invalidInfoPlist = $0 { true } else { false }
    }
  }
}

// MARK: ATS

private func ats(_ value: Any, minOS: String = "15.0") throws -> [Finding] {
  try Fixtures.report {
    $0.infoPlist["NSAppTransportSecurity"] = value
    $0.infoPlist["MinimumOSVersion"] = minOS
  }.findings.filter { $0.id.hasPrefix("IOS-ATS") }
}

@Test func atsArbitraryLoadsAlone() throws {
  let f = try ats(["NSAllowsArbitraryLoads": true])
  #expect(f.count == 1 && f[0].severity == .medium && f[0].status == .confirmed)
}

@Test func atsArbitraryLoadsOverriddenByWebContent() throws {
  let plist: [String: Any] = [
    "NSAllowsArbitraryLoads": true, "NSAllowsArbitraryLoadsInWebContent": true,
  ]
  let modern = try ats(plist).first { $0.id == "IOS-ATS-001" }
  #expect(modern?.severity == .info && modern?.status == .informational)
  let legacy = try ats(plist, minOS: "9.0").first { $0.id == "IOS-ATS-001" }
  #expect(legacy?.severity == .medium && legacy?.status == .confirmed)
}

@Test func atsExceptionDomainHTTP() throws {
  func domain(subdomains: Bool) throws -> Finding? {
    try ats([
      "NSExceptionDomains": [
        "example.com": [
          "NSExceptionAllowsInsecureHTTPLoads": true, "NSIncludesSubdomains": subdomains,
        ]
      ]
    ]).first { $0.id == "IOS-ATS-004" }
  }
  #expect(try domain(subdomains: false)?.severity == .low)
  #expect(try domain(subdomains: true)?.severity == .medium)
}

@Test func atsWeakTLS() throws {
  let f = try ats([
    "NSExceptionDomains": ["example.com": ["NSExceptionMinimumTLSVersion": "TLSv1.0"]]
  ])
  #expect(f.contains { $0.id == "IOS-ATS-006" && $0.severity == .medium })
}

@Test func atsMalformedExceptionDomainsDoNotCrash() throws {
  let f = try ats(["NSExceptionDomains": ["not", "a", "dict"]])
  #expect(f.contains { $0.id == "IOS-ATS-000" })
  #expect(try ats("a string").contains { $0.id == "IOS-ATS-000" })
}
