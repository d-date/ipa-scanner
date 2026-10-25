import Foundation
import MachOFixtures
import Testing

@testable import IPAScannerCore

private func signedMain(_ ents: [String: Any]?, team: String = "ABCDE12345") -> Data {
  var img = TestImage()
  img.symbols = TestImage.hardenedSymbols
  img.signature = sampleSignature(entitlements: ents.map(plistXML), team: team)
  return img.data()
}

/// Mimics a CMS-wrapped profile: DER noise around the XML plist.
private func profile(_ dict: [String: Any]) -> Data {
  Data([0x30, 0x82, 0x0a, 0xbc, 0x06, 0x09]) + utf8(plistXML(dict))
    + Data([0x31, 0x82, 0x01, 0x00, 0xff])
}

@Suite struct SigningPluginTests {
  private let plugin = SigningPlugin()

  @Test func getTaskAllowInAppStoreBuildIsHigh() throws {
    let b = ipa(main: signedMain(["get-task-allow": true])) {
      $0.add("SC_Info/Demo.sinf", Data([1, 2]))
    }
    let r = try run(plugin, b)
    let f = try #require(r.finding("IOS-ENT-001"))
    #expect(f.severity == .high && f.status == .confirmed && f.mastg == ["MASTG-TEST-0261"])
    #expect(f.evidence["distribution"] == "app_store")
    #expect(r.check("entitlements")?.outcome == .completed)
  }

  @Test func getTaskAllowIsInformationalForDevelopmentProfile() throws {
    let prof = profile([
      "Name": "Dev", "UUID": "1234", "TeamIdentifier": ["ABCDE12345"],
      "ProvisionedDevices": ["00008030-001A2B3C4D5E6F70"],
      "Entitlements": ["get-task-allow": true, "application-identifier": "ABCDE12345.*"],
      "ExpirationDate": Date(timeIntervalSinceNow: 86400 * 30),
    ])
    let b = ipa(
      main: signedMain([
        "get-task-allow": true, "application-identifier": "ABCDE12345.com.example.demo",
      ])
    ) {
      $0.add("embedded.mobileprovision", prof)
    }
    let r = try run(plugin, b)
    #expect(r.finding("IOS-ENT-001")?.status == .informational)
    #expect(r.finding("IOS-ENT-001")?.severity == .info)
    #expect(r.finding("IOS-SIGN-101")?.evidence["distribution"] == "development")
    let p = try #require(r.finding("IOS-PROFILE-001"))
    #expect(p.evidence["provisioned_device_count"] == 1)
    #expect(p.evidence["cms_signature_verified"] == false)
    #expect(r.check("provisioning-profile")?.outcome == .partial)
    #expect(r.check("provisioning-profile")?.reason?.contains("CMS") == true)
    #expect(r.finding("IOS-ENT-010") == nil)
    // The raw UDID must not leak into the report.
    let json = try reportJSON(plugin, b)
    #expect(!json.contains("00008030-001A2B3C4D5E6F70"))
  }

  @Test func adHocEnterpriseAndUnknownDistribution() throws {
    func dist(_ p: [String: Any]) throws -> String? {
      let b = ipa(main: signedMain(["get-task-allow": false])) {
        $0.add("embedded.mobileprovision", profile(p))
      }
      if case .string(let s)? = try run(plugin, b).finding("IOS-SIGN-101")?.evidence["distribution"]
      {
        return s
      }
      return nil
    }
    #expect(
      try dist(["ProvisionedDevices": ["a"], "Entitlements": ["get-task-allow": false]]) == "ad_hoc"
    )
    #expect(try dist(["ProvisionsAllDevices": true]) == "enterprise")
    #expect(try dist(["Name": "x"]) == "unknown")
  }

  @Test func getTaskAllowInEnterpriseBuildIsHigh() throws {
    let b = ipa(main: signedMain(["get-task-allow": true])) {
      $0.add(
        "embedded.mobileprovision",
        profile(["ProvisionsAllDevices": true, "Entitlements": ["get-task-allow": true]]))
    }
    #expect(try run(plugin, b).finding("IOS-ENT-001")?.severity == .high)
  }

  @Test func missingEntitlementsBlobIsNotTestedNotSafe() throws {
    let r = try run(plugin, ipa(main: signedMain(nil)))
    #expect(r.check("entitlements")?.outcome == .notTested)
    #expect(r.check("entitlements")?.reason?.contains("no entitlements") == true)
    #expect(!r.findings.contains { $0.id.hasPrefix("IOS-ENT-") })
  }

  @Test func unsignedBinaryIsNotTested() throws {
    var img = TestImage()
    img.symbols = TestImage.hardenedSymbols
    let r = try run(plugin, ipa(main: img.data()))
    #expect(r.check("entitlements")?.outcome == .notTested)
    #expect(r.check("code-signature")?.outcome == .notTested)
    #expect(r.finding("IOS-SIGN-001")?.status == .potential)
    #expect(!r.findings.contains { $0.id.hasPrefix("IOS-ENT-") })
  }

  @Test func derOnlyEntitlementsArePartial() throws {
    var img = TestImage()
    img.signature = sampleSignature(entitlements: nil, entitlementsDER: Data([0x70, 0x00]))
    let r = try run(plugin, ipa(main: img.data()))
    #expect(r.check("entitlements")?.outcome == .partial)
    #expect(r.check("entitlements")?.reason?.contains("DER") == true)
  }

  @Test func signatureIsNeverClaimedValid() throws {
    let r = try run(plugin, ipa(main: signedMain([:])))
    let v = try #require(r.check("code-signature-validity"))
    #expect(v.outcome == .notTested && v.reason == "CMS signature verification not implemented")
    let info = try #require(r.finding("IOS-SIGN-100"))
    #expect(info.evidence["signature_verified"] == false)
    #expect(info.evidence["team_identifier"] == "ABCDE12345")
    #expect(info.evidence["cms_signature_present"] == true)
    for f in r.findings { #expect(!f.title.lowercased().contains("valid signature")) }
  }

  @Test func teamIdentifierMismatch() throws {
    let b = ipa(
      main: signedMain([
        "com.apple.developer.team-identifier": "ZZZZZZZZZZ",
        "application-identifier": "YYYYYYYYYY.com.example.demo",
      ]))
    let f = try #require(try run(plugin, b).finding("IOS-ENT-002"))
    #expect(f.status == .potential)
    guard case .array(let m)? = f.evidence["mismatches"] else {
      Issue.record("no mismatches")
      return
    }
    #expect(m.count == 2)
  }

  @Test func sharedDataEntitlements() throws {
    let ents: [String: Any] = [
      "keychain-access-groups": ["ABCDE12345.*", "ABCDE12345.shared"],
      "com.apple.security.application-groups": ["group.com.example.demo"],
      "com.apple.developer.associated-domains": ["applinks:example.com", "applinks:*.example.org"],
      "aps-environment": "development",
      "com.apple.developer.icloud-services": ["CloudKit"],
    ]
    let b = ipa(main: signedMain(ents)) { $0.add("SC_Info/Demo.sinf", Data([1])) }
    let r = try run(plugin, b)
    #expect(r.finding("IOS-ENT-003")?.severity == .medium)
    #expect(r.finding("IOS-ENT-004")?.mastg == ["MASTG-TEST-0388"])
    let domains = try #require(r.finding("IOS-ENT-005"))
    #expect(domains.severity == .low && domains.mastg == ["MASTG-TEST-0395"])
    #expect(r.finding("IOS-ENT-006")?.severity == .low)
    #expect(r.finding("IOS-ENT-007")?.status == .informational)
  }

  @Test func privilegedAndSensitiveEntitlements() throws {
    let ents: [String: Any] = [
      "com.apple.private.security.no-container": true, "task_for_pid-allow": true,
      "com.apple.security.cs.disable-library-validation": true,
      "com.apple.developer.healthkit": true,
      "com.apple.developer.nfc.readersession.formats": ["NDEF"],
    ]
    let r = try run(plugin, ipa(main: signedMain(ents)))
    let priv = try #require(r.finding("IOS-ENT-008"))
    #expect(
      priv.severity == .high && priv.status == .potential && priv.mastg == ["MASTG-TEST-0362"])
    guard case .array(let keys)? = priv.evidence["entitlements"] else {
      Issue.record("no keys")
      return
    }
    #expect(keys.count == 3)
    #expect(r.finding("IOS-ENT-009")?.status == .informational)
  }

  @Test func binaryEntitlementsNotGrantedByProfile() throws {
    let prof = profile([
      "ProvisionedDevices": ["a"],
      "Entitlements": [
        "application-identifier": "ABCDE12345.*", "keychain-access-groups": ["ABCDE12345.*"],
        "get-task-allow": false,
      ],
    ])
    let ents: [String: Any] = [
      "application-identifier": "ABCDE12345.com.example.demo",
      "keychain-access-groups": ["ABCDE12345.com.example.demo"],
      "com.apple.developer.healthkit": true,
    ]
    let r = try run(
      plugin, ipa(main: signedMain(ents)) { $0.add("embedded.mobileprovision", prof) })
    let f = try #require(r.finding("IOS-ENT-010"))
    #expect(f.evidence["entitlements"] == .array(["com.apple.developer.healthkit"]))
  }

  @Test func expiredProfile() throws {
    let prof = profile([
      "ProvisionedDevices": ["a"], "ExpirationDate": Date(timeIntervalSince1970: 1_000_000),
    ])
    let r = try run(plugin, ipa(main: signedMain([:])) { $0.add("embedded.mobileprovision", prof) })
    #expect(r.finding("IOS-PROFILE-001")?.evidence["expired"] == true)
  }

  @Test func garbageProfileIsNotTested() throws {
    let r = try run(
      plugin, ipa(main: signedMain([:])) { $0.add("embedded.mobileprovision", Data([1, 2, 3])) })
    #expect(r.check("provisioning-profile")?.outcome == .notTested)
  }
}
