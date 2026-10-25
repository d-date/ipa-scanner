import Foundation

@testable import IPAScannerCore

enum Fixtures {
  /// Scans a synthetic IPA built from `configure`.
  static func report(
    plugins: [any ScannerPlugin] = [InfoPlistPlugin()],
    _ configure: (inout IPABuilder) -> Void = { _ in }
  ) throws -> ScanReport {
    var b = IPABuilder()
    configure(&b)
    return try Scanner(plugins: plugins).scan(ipa: try b.write())
  }

  static func tempDirectory() throws -> URL {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(
      "ipa-scanner-tests-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    return dir
  }

  static func framework(version: String?) -> Component {
    Component(
      name: "Alamofire", bundleIdentifier: "org.alamofire.Alamofire", version: version,
      versionConfidence: .high, path: "Payload/Demo.app/Frameworks/Alamofire.framework",
      executableSHA256: String(repeating: "ab", count: 32), teamIdentifier: "TEAM123456",
      purl: version == nil ? nil : "pkg:swift/github.com/Alamofire/Alamofire@\(version!)",
      evidence: ["Info.plist CFBundleShortVersionString"])
  }
}
