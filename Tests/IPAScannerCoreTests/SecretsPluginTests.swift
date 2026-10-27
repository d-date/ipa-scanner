import Foundation
import MachOFixtures
import Testing

@testable import IPAScannerCore

// Secret-shaped fixtures are assembled at runtime so this file itself never contains a literal that
// secret scanners (or this tool) would flag.
private let aws = "AK" + "IA" + "Z7Q4P2M8X5N3B6V9"
private let awsSecret = "wJalrXUtnFEMI" + "/K7MDENGbPxRfiCYzEXAMPLEKEY"
private let github = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
private let slack = "xo" + "xb-" + "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"
private let stripeLive = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
private let stripeRestricted = "rk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
private let stripePublishable = "pk_" + "live_" + "TYooMQauvdEDq54NiTphI7jx"
private let googleKey = "AI" + "za" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"
private let pemBody =
  "MIIEowIBAAKCAQEA7VJTUt9Us8cKjMzEfYyjiWA4R4M2bS1GB4t7NXp98C3SC6dVMvDuictGeurT8jNbvJZ"
private let pem =
  "-----BEGIN RSA " + "PRIVATE KEY-----\n\(pemBody)\nabcdEFGH1234\n-----END RSA "
  + "PRIVATE KEY-----\n"
private let password = "Tr0ub4dor&3xK9qZ"

private func b64url(_ s: String) -> String {
  Data(s.utf8).base64EncodedString().replacingOccurrences(of: "+", with: "-")
    .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
}
private func jwt(alg: String = "HS256") -> String {
  b64url("{\"alg\":\"\(alg)\",\"typ\":\"JWT\"}") + "."
    + b64url("{\"sub\":\"1234567890\",\"name\":\"John Doe\"}") + "."
    + b64url("signature-bytes-here")
}

private func secretsIPA(_ files: [String: String], main: Data? = nil) -> IPABuilder {
  var b = IPABuilder()
  b.add("Demo", main ?? hardenedImage().data())
  for (path, content) in files { b.add(path, utf8(content)) }
  return b
}

@Suite struct SecretsPluginTests {
  private let plugin = SecretsPlugin()

  struct Case: CustomTestStringConvertible, Sendable {
    var name: String
    var file: String
    var content: String
    var secret: String
    var id: String
    var severity: Severity
    var status: FindingStatus
    var testDescription: String { name }
  }

  static let cases: [Case] = [
    Case(
      name: "pem", file: "keys/server.pem", content: pem, secret: pemBody, id: "IOS-SECRET-001",
      severity: .high, status: .confirmed),
    Case(
      name: "aws id only", file: "a.json", content: "{\"id\": \"\(aws)\"}", secret: aws,
      id: "IOS-SECRET-002", severity: .medium, status: .potential),
    Case(
      name: "aws pair", file: "a.properties",
      content: "aws_access_key_id=\(aws)\naws_secret_access_key=\(awsSecret)\n", secret: aws,
      id: "IOS-SECRET-002", severity: .high, status: .confirmed),
    Case(
      name: "gcp service account", file: "sa.json",
      content:
        "{\"type\": \"service_account\", \"private_key_id\": \"0123456789abcdef0123456789abcdef01234567\", \"private_key\": \"-----BEGIN PRIVATE "
        + "KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\\n-----END PRIVATE " + "KEY-----\\n\"}",
      secret: "0123456789abcdef0123456789abcdef01234567", id: "IOS-SECRET-003", severity: .high,
      status: .confirmed),
    Case(
      name: "google api key", file: "cfg.json", content: "{\"key\": \"\(googleKey)\"}",
      secret: googleKey, id: "IOS-SECRET-004", severity: .info, status: .informational),
    Case(
      name: "firebase url", file: "cfg.json",
      content: "{\"db\": \"https://demo-1234-default-rtdb.firebaseio.com\"}", secret: "NOSECRET",
      id: "IOS-SECRET-006", severity: .info, status: .informational),
    Case(
      name: "stripe sk", file: "s.txt", content: "key=\(stripeLive)", secret: stripeLive,
      id: "IOS-SECRET-007", severity: .high, status: .confirmed),
    Case(
      name: "stripe rk", file: "s.txt", content: "key=\(stripeRestricted)",
      secret: stripeRestricted, id: "IOS-SECRET-008", severity: .medium, status: .confirmed),
    Case(
      name: "stripe pk", file: "s.txt", content: "key=\(stripePublishable)",
      secret: stripePublishable, id: "IOS-SECRET-009", severity: .info, status: .informational),
    Case(
      name: "github", file: "t.yml", content: "token: \(github)", secret: github,
      id: "IOS-SECRET-010", severity: .high, status: .confirmed),
    Case(
      name: "slack", file: "t.env", content: "SLACK=\(slack)", secret: slack, id: "IOS-SECRET-011",
      severity: .high, status: .confirmed),
    Case(
      name: "jwt", file: "t.js", content: "const t = '\(jwt())';", secret: jwt(),
      id: "IOS-SECRET-012", severity: .medium, status: .potential),
    Case(
      name: "password", file: "c.cfg", content: "db_password = \"\(password)\"\n", secret: password,
      id: "IOS-SECRET-013", severity: .medium, status: .potential),
    Case(
      name: "json client_secret", file: "c.json", content: "{\"client_secret\": \"\(password)\"}",
      secret: password, id: "IOS-SECRET-013", severity: .medium, status: .potential),
  ]

  @Test(arguments: cases)
  func ruleFiresAndNeverLeaksTheValue(_ c: Case) throws {
    let b = secretsIPA([c.file: c.content])
    let r = try run(plugin, b)
    let f = try #require(r.findings(c.id).first, "no \(c.id) for \(c.name)")
    #expect(f.severity == c.severity && f.status == c.status)
    #expect(f.location == "Payload/Demo.app/\(c.file)")
    #expect(f.mastg == ["MASTG-TEST-0214"])
    #expect(f.evidence["fingerprint"] != nil && f.evidence["rule"] != nil)
    if c.secret != "NOSECRET" {
      let json = try reportJSON(plugin, b)
      #expect(!json.contains(c.secret), "raw secret leaked for \(c.name)")
      if c.id == "IOS-SECRET-002" && c.severity == .high { #expect(!json.contains(awsSecret)) }
    }
  }

  @Test func maskingFormat() {
    #expect(SecretMask.mask(aws) == "AKIA************B6V9 (len 20)")
    #expect(SecretMask.mask("short-secret-1") == "************** (len 14)")
    #expect(SecretMask.mask("0123456789abcdef").hasPrefix("0123********cdef"))
    #expect(SecretMask.fingerprint("x").count == 12)
    #expect(SecretMask.fingerprint("x") == SecretMask.fingerprint("x"))
  }

  @Test func evidenceCarriesMaskedValueAndStableFingerprint() throws {
    let b = secretsIPA(["a.json": "{\"id\": \"\(aws)\"}"])
    let f = try #require(try run(plugin, b).finding("IOS-SECRET-002"))
    #expect(f.evidence["masked"] == "AKIA************B6V9 (len 20)")
    #expect(f.evidence["fingerprint"] == .string(SecretMask.fingerprint(aws)))
    #expect(f.evidence["line"] == 1)
    let again = try #require(try run(plugin, b).finding("IOS-SECRET-002"))
    #expect(again.fingerprint == f.fingerprint)
  }

  @Test func googleKeyIsInformationalNeverHigh() throws {
    let r = try run(plugin, secretsIPA(["x.json": "\"\(googleKey)\""]))
    let f = try #require(r.finding("IOS-SECRET-004"))
    #expect(f.severity == .info && f.status == .informational)
    #expect(r.findings.allSatisfy { $0.severity < .high })
  }

  @Test func googleServiceInfoPlistIsInformationalAndDeduplicated() throws {
    var b = secretsIPA([:])
    b.add(
      "GoogleService-Info.plist", utf8(plistXML(["API_KEY": googleKey, "GCM_SENDER_ID": "123"])))
    let r = try run(plugin, b)
    let f = try #require(r.finding("IOS-SECRET-005"))
    #expect(f.status == .informational && f.severity == .info)
    #expect(f.evidence["masked"] == .string(SecretMask.mask(googleKey)))
    #expect(r.findings("IOS-SECRET-004").isEmpty)
    #expect(!(try reportJSON(plugin, b)).contains(googleKey))
  }

  @Test func duplicateValueInOneFileReportedOnce() throws {
    let r = try run(plugin, secretsIPA(["a.txt": "\(github)\nagain \(github)\n"]))
    #expect(r.findings("IOS-SECRET-010").count == 1)
  }

  @Test(arguments: [
    "password = \"changeme-please-now\"", "password = \"your_password_here\"",
    "password = \"aaaaaaaaaaaaaaaa\"", "password = \"${DB_PASSWORD}\"",
    "secret = \"<insert-secret>\"",
    "password = \"Enter your password\"", "password = \"short\"",
  ])
  func placeholdersAndLowEntropyAreIgnored(_ line: String) throws {
    let r = try run(plugin, secretsIPA(["c.cfg": line]))
    #expect(r.finding("IOS-SECRET-013") == nil, "\(line)")
  }

  @Test func plistValuesAreDecodedIncludingBinaryPlists() throws {
    var b = secretsIPA([:])
    b.add("Settings.plist", binaryPlist(["api": ["client_secret": password]]))
    let r = try run(plugin, b)
    let f = try #require(r.finding("IOS-SECRET-013"))
    #expect(f.evidence["source"] == "plist")
    #expect(f.evidence["plist_key"] == "api/client_secret")
    #expect(!(try reportJSON(plugin, b)).contains(password))
  }

  @Test func jwtNoneAlgorithmIsNoted() throws {
    let r = try run(plugin, secretsIPA(["t.txt": jwt(alg: "none")]))
    #expect(r.finding("IOS-SECRET-012")?.evidence["alg"] == "none")
    // Not decodable as a JWT header: dropped.
    #expect(
      try run(plugin, secretsIPA(["t.txt": "eyJhYmNkZWZnaGlqa2w.eyJhYmNkZWZnaGlqa2w.sig"])).finding(
        "IOS-SECRET-012") == nil)
  }

  @Test func privateKeyFileNamesAndDebugConfig() throws {
    var b = secretsIPA([:])
    b.add("client.p12", Data([1, 2, 3]))
    b.add("id_rsa", Data([1]))
    b.add(".env", utf8("MODE=debug"))
    b.add("Debug.plist", utf8(plistXML(["stagingURL": "https://staging.example.com"])))
    b.add("Build.xcconfig", utf8("A = B"))
    let r = try run(plugin, b)
    let names = r.findings("IOS-SECRET-014")
    #expect(names.count == 3)
    #expect(names.allSatisfy { $0.status == .potential && $0.evidence["basis"] != nil })
    let dbg = try #require(r.finding("IOS-SECRET-015"))
    #expect(dbg.status == .informational)
  }

  @Test func oversizedAndBinaryNoiseFilesAreSkippedAndRecorded() throws {
    var b = secretsIPA([:])
    b.add("big.json", utf8(github) + Data(repeating: 0x20, count: 3 << 20))
    let r = try run(plugin, b)
    #expect(r.findings.isEmpty)
    #expect(r.check("secrets-files")?.outcome == .partial)
    #expect(r.check("secrets-files")?.reason?.contains("big.json") == true)
  }

  @Test func binaryStringsAreScanned() throws {
    let img = hardenedImage {
      $0.blobs = [(0x2000, utf8("token=\(github)\0")), (0x3000, utf8("\u{1}\u{2}ab\0short\0"))]
    }
    let b = secretsIPA([:], main: img.data())
    let r = try run(plugin, b)
    let f = try #require(r.finding("IOS-SECRET-010"))
    #expect(f.evidence["source"] == "binary")
    #expect(f.mastg == ["MASTG-TEST-0213"])
    guard case .int(let off)? = f.evidence["offset"] else {
      Issue.record("no offset")
      return
    }
    #expect(off >= 0x2000 && off < 0x2100)
    #expect(r.check("secrets-binaries")?.outcome == .completed)
    #expect(!(try reportJSON(plugin, b)).contains(github))
  }

  // The anchor prefilter must keep neighbouring strings so the AWS id/secret pairing still sees
  // the secret stored as a separate C string, and must honour case-insensitive rules.
  @Test func binaryPrefilterKeepsContextAndCaseInsensitiveRules() throws {
    let img = hardenedImage {
      $0.blobs = [
        (0x2000, utf8("aws_access_key_id=\(aws)\0\u{2}aws_secret_access_key=\(awsSecret)\0")),
        (0x2800, utf8("DB_PASSWORD = \"Zq8#Lm2!Vx7@Rt4$\"\0")),
        (0x3000, utf8("HTTPS://DEMO-APP.FIREBASEIO.COM/\0")),
      ]
    }
    let r = try run(plugin, secretsIPA([:], main: img.data()))
    #expect(r.finding("IOS-SECRET-002")?.severity == .high)
    #expect(r.finding("IOS-SECRET-013") != nil)
    #expect(r.finding("IOS-SECRET-006") != nil)
  }

  @Test func encryptedRangeIsSkippedAndOutcomeIsPartial() throws {
    let other = "gh" + "s_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
    let img = hardenedImage {
      $0.cryptID = 1  // encrypted file range 0x1000..<0x3000
      $0.blobs = [(0x1100, utf8("inside=\(github)\0")), (0x3100, utf8("outside=\(other)\0"))]
    }
    let r = try run(plugin, secretsIPA([:], main: img.data()))
    let hits = r.findings("IOS-SECRET-010")
    #expect(hits.count == 1)
    #expect(hits.first?.evidence["fingerprint"] == .string(SecretMask.fingerprint(other)))
    let c = try #require(r.check("secrets-binaries"))
    #expect(c.outcome == .partial && c.reason?.contains("FairPlay") == true)
  }

  @Test func outOfRangeCryptRecordIsPartialAndStillScansEverything() throws {
    let img = hardenedImage {
      $0.cryptID = 1
      $0.cryptOffset = 0x10_0000
      $0.padToCryptRange = false
      $0.blobs = [(0x1100, utf8("v=\(github)\0"))]
    }
    let r = try run(plugin, secretsIPA([:], main: img.data()))
    #expect(r.findings("IOS-SECRET-010").count == 1)
    let c = try #require(r.check("secrets-binaries"))
    #expect(c.outcome == .partial && c.reason?.contains("outside its slice") == true)
  }

  @Test func unparsableBinaryIsNotScannedAndNotTested() throws {
    let r = try run(plugin, secretsIPA([:], main: utf8("not macho " + github)))
    #expect(r.finding("IOS-SECRET-010") == nil)
    #expect(r.check("secrets-binaries")?.outcome == .notTested)
  }

  @Test func bareOpenSSLStylePEMHeaderInBinaryIsDowngraded() throws {
    let header = "-----BEGIN RSA " + "PRIVATE KEY-----"
    let img = hardenedImage { $0.blobs = [(0x2000, utf8(header + "\0"))] }
    let f = try #require(
      try run(plugin, secretsIPA([:], main: img.data())).finding("IOS-SECRET-001"))
    #expect(f.severity == .low && f.status == .potential && f.confidence == .low)
  }

  @Test func ruleTableCompiles() {
    #expect(SecretRules.all.count >= 12)
    #expect(Set(SecretRules.all.map(\.name)).count == SecretRules.all.count)
  }
}
