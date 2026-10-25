import Foundation
import MachOFixtures
import Testing

@testable import IPAScannerCore

#if canImport(FoundationNetworking)
  import FoundationNetworking
#endif

private final class Recorder: @unchecked Sendable {
  private let lock = NSLock()
  private(set) var requests: [(url: String, body: String)] = []
  func add(_ r: URLRequest) {
    lock.lock()
    defer { lock.unlock() }
    requests.append(
      (r.url?.absoluteString ?? "", String(decoding: r.httpBody ?? Data(), as: UTF8.self)))
  }
}

private func framework(
  _ b: inout IPABuilder, name: String, id: String?, short: String?, build: String?,
  license: Bool = false
) {
  var plist: [String: Any] = ["CFBundleExecutable": name]
  if let id { plist["CFBundleIdentifier"] = id }
  if let short { plist["CFBundleShortVersionString"] = short }
  if let build { plist["CFBundleVersion"] = build }
  b.add("Frameworks/\(name).framework/Info.plist", utf8(plistXML(plist)))
  var img = TestImage()
  img.fileType = 6
  img.symbols = TestImage.hardenedSymbols
  img.signature = sampleSignature(team: "TEAMID1234")
  b.add("Frameworks/\(name).framework/\(name)", img.data())
  if license { b.add("Frameworks/\(name).framework/LICENSE.txt", utf8("MIT")) }
}

private func osvClient(_ recorder: Recorder, vulnID: String = "GHSA-test-0001", fail: Bool = false)
  -> OSVClient
{
  OSVClient(transport: { req in
    recorder.add(req)
    if fail { throw OSVError.timeout }
    let url = req.url?.absoluteString ?? ""
    if url.hasSuffix("/v1/querybatch") {
      let body = (try? JSONSerialization.jsonObject(with: req.httpBody ?? Data())) as? [String: Any]
      let n = (body?["queries"] as? [Any])?.count ?? 0
      // First purl has a vulnerability, the rest none.
      let results: [[String: Any]] = (0..<n).map {
        $0 == 0 ? ["vulns": [["id": vulnID, "modified": "2024-01-01T00:00:00Z"]]] : [:]
      }
      return try JSONSerialization.data(withJSONObject: ["results": results])
    }
    return try JSONSerialization.data(withJSONObject: [
      "id": vulnID, "summary": "Test advisory", "aliases": ["CVE-2024-0001"],
      "database_specific": ["severity": "HIGH"],
    ])
  })
}

@Suite struct FrameworksPluginTests {
  @Test func knownSDKGetsPurlHashTeamAndLicense() throws {
    var b = ipa(main: hardenedImage().data())
    framework(
      &b, name: "Alamofire", id: "org.alamofire.Alamofire", short: "5.8.1", build: "5.8.1",
      license: true)
    b.add("Frameworks/Alamofire.framework/PrivacyInfo.xcprivacy", utf8("<plist/>"))
    let exe = try #require(b.files["Payload/Demo.app/Frameworks/Alamofire.framework/Alamofire"])
    let r = try run(FrameworksPlugin(), b)
    let c = try #require(r.components.first)
    #expect(r.components.count == 1)
    #expect(c.purl == "pkg:swift/github.com/Alamofire/Alamofire@5.8.1")
    #expect(c.version == "5.8.1" && c.versionConfidence == .high)
    #expect(c.executableSHA256 == ScanContext.sha256(exe))
    #expect(c.teamIdentifier == "TEAMID1234")
    #expect(c.licenseFiles == ["Payload/Demo.app/Frameworks/Alamofire.framework/LICENSE.txt"])
    #expect(c.evidence.contains("PrivacyInfo.xcprivacy present"))
    #expect(r.finding("IOS-SDK-001") != nil)
    #expect(r.finding("IOS-SDK-002") == nil)
  }

  @Test func versionConfidenceRules() {
    #expect(FrameworksPlugin.versionInfo(short: "5.8.1", build: "1").1 == .high)
    #expect(FrameworksPlugin.versionInfo(short: nil, build: "2024.1").1 == .medium)
    #expect(FrameworksPlugin.versionInfo(short: "1.0", build: "1").1 == .low)
    // Only 1.0 + build 1 is the Xcode template default.
    #expect(FrameworksPlugin.versionInfo(short: "1.0", build: "88").1 == .high)
    #expect(FrameworksPlugin.versionInfo(short: nil, build: nil).1 == .low)
  }

  @Test func unknownBundleHasNoPurlAndUnknownVersionIsNotTested() throws {
    var b = ipa(main: hardenedImage().data())
    framework(&b, name: "Mystery", id: "com.vendor.Mystery", short: "1.0", build: "1")
    framework(&b, name: "Alamofire", id: "org.alamofire.Alamofire", short: "1.0", build: "1")
    let r = try run(FrameworksPlugin(), b)
    let mystery = try #require(r.components.first { $0.name == "Mystery" })
    #expect(mystery.purl == nil && mystery.versionConfidence == .low)
    // Known SDK but template version: purl without an invented version.
    #expect(
      r.components.first { $0.name == "Alamofire" }?.purl
        == "pkg:swift/github.com/Alamofire/Alamofire")
    let f = try #require(r.finding("IOS-SDK-002"))
    #expect(f.status == .notTested)
    #expect(r.check("sdk-vulnerability-matching")?.outcome == .notTested)
  }

  @Test func osvDisabledMatchingIsNotTestedWithNoNetwork() throws {
    var b = ipa(main: hardenedImage().data())
    framework(&b, name: "Alamofire", id: "org.alamofire.Alamofire", short: "5.8.1", build: "5")
    let r = try run(FrameworksPlugin(), b)
    let c = try #require(r.check("sdk-vulnerability-matching"))
    #expect(c.outcome == .notTested && c.mastg == ["MASTG-TEST-0275"])
    #expect(c.reason?.contains("not enabled") == true)
    #expect(!r.findings.contains { $0.id == "IOS-SDK-VULN" })
  }

  @Test func osvMatchProducesPotentialFindingAndListsUnmatchedComponents() throws {
    var b = ipa(main: hardenedImage().data())
    framework(&b, name: "Alamofire", id: "org.alamofire.Alamofire", short: "5.8.1", build: "5")
    framework(&b, name: "Mystery", id: "com.vendor.Mystery", short: "2.0", build: "2")
    // Xcode template version.
    framework(&b, name: "Kingfisher", id: "onevcat.Kingfisher", short: "1.0", build: "1")
    b.add(
      "Frameworks/libfoo.dylib",
      {
        var i = TestImage()
        i.fileType = 6
        return i.data()
      }())
    let rec = Recorder()
    let r = try run(FrameworksPlugin(osv: osvClient(rec)), b)

    let v = try #require(r.finding("IOS-SDK-VULN"))
    #expect(v.status == .potential && v.confidence == .medium && v.severity == .high)
    #expect(v.evidence["osv_id"] == "GHSA-test-0001")
    #expect(v.evidence["purl"] == "pkg:swift/github.com/Alamofire/Alamofire@5.8.1")
    #expect(v.mastg == ["MASTG-TEST-0275"])
    // Only the component with purl AND high-confidence version was queried.
    let batch = try #require(rec.requests.first { $0.url.hasSuffix("/v1/querybatch") })
    #expect(batch.body.contains("Alamofire@5.8.1"))
    #expect(!batch.body.contains("Kingfisher") && !batch.body.contains("Mystery"))
    let c = try #require(r.check("sdk-vulnerability-matching"))
    #expect(c.outcome == .partial)
    #expect(c.reason?.contains("Mystery") == true && c.reason?.contains("libfoo") == true)
    guard
      case .array(let nm)? = r.finding("IOS-SDK-001")?.evidence["not_matched_for_vulnerabilities"]
    else {
      Issue.record("no not-matched list")
      return
    }
    #expect(nm.count == 3)
  }

  @Test func osvFailureIsRecordedNotSilentlySafe() throws {
    var b = ipa(main: hardenedImage().data())
    framework(&b, name: "Alamofire", id: "org.alamofire.Alamofire", short: "5.8.1", build: "5")
    let r = try run(FrameworksPlugin(osv: osvClient(Recorder(), fail: true)), b)
    #expect(r.check("sdk-vulnerability-matching")?.outcome == .failed)
    #expect(!r.findings.contains { $0.id == "IOS-SDK-VULN" })
  }

  @Test func osvEnabledButNothingMatchableIsNotTested() throws {
    var b = ipa(main: hardenedImage().data())
    framework(&b, name: "Mystery", id: "com.vendor.Mystery", short: "2.0", build: "2")
    let rec = Recorder()
    let r = try run(FrameworksPlugin(osv: osvClient(rec)), b)
    #expect(r.check("sdk-vulnerability-matching")?.outcome == .notTested)
    #expect(rec.requests.isEmpty)
  }

  @Test func noFrameworksStillRecordsInventoryLimit() throws {
    let r = try run(FrameworksPlugin(), ipa(main: hardenedImage().data()))
    #expect(r.components.isEmpty && r.findings.isEmpty)
    #expect(r.check("sdk-inventory")?.outcome == .partial)
  }

  @Test func firebaseModulesMapByPrefix() throws {
    var b = ipa(main: hardenedImage().data())
    framework(
      &b, name: "FirebaseCore", id: "org.cocoapods.FirebaseCore", short: "10.20.0", build: "1")
    let c = try #require(try run(FrameworksPlugin(), b).components.first)
    #expect(c.purl == "pkg:swift/github.com/firebase/firebase-ios-sdk@10.20.0")
  }

  @Test func osvClientParsesBatchAndDetails() throws {
    let client = osvClient(Recorder(), vulnID: "GHSA-x")
    let out = try client.query(purls: ["pkg:swift/a/b@1", "pkg:swift/c/d@2"])
    #expect(out["pkg:swift/a/b@1"]?.first?.severity == .high)
    #expect(out["pkg:swift/a/b@1"]?.first?.aliases == ["CVE-2024-0001"])
    #expect(out["pkg:swift/c/d@2"]?.isEmpty == true)
    #expect(OSVVuln(id: "x").severity == .medium)
    let bad = OSVClient(transport: { _ in Data("{}".utf8) })
    #expect(throws: OSVError.self) { try bad.query(purls: ["pkg:swift/a/b@1"]) }
  }
}
