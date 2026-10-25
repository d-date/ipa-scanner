import Foundation
import ZipFixtures

/// Builds synthetic IPAs on disk for tests. Files are placed relative to the archive root.
struct IPABuilder {
  var appName = "Demo"
  var infoPlist: [String: Any] = [
    "CFBundleIdentifier": "com.example.demo",
    "CFBundleExecutable": "Demo",
    "CFBundleShortVersionString": "1.0",
    "CFBundleVersion": "1",
    "MinimumOSVersion": "15.0",
  ]
  var files: [String: Data] = [:]
  var extraEntries: [ZipFixture.Entry] = []

  var appRoot: String { "Payload/\(appName).app" }

  /// Adds a file inside the .app bundle.
  mutating func add(_ relativePath: String, _ data: Data) {
    files["\(appRoot)/\(relativePath)"] = data
  }

  func zipData() throws -> Data {
    let plist = try PropertyListSerialization.data(
      fromPropertyList: infoPlist, format: .xml, options: 0)
    var entries = [ZipFixture.Entry(path: "\(appRoot)/Info.plist", data: plist)]
    entries += files.sorted { $0.key < $1.key }.map {
      ZipFixture.Entry(path: $0.key, data: $0.value)
    }
    return ZipFixture.storedZip(entries + extraEntries)
  }

  /// Writes the IPA into a fresh temporary directory and returns its URL.
  func write(name: String = "Demo.ipa") throws -> URL {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(
      "ipa-scanner-tests-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    let url = dir.appendingPathComponent(name)
    try zipData().write(to: url)
    return url
  }
}
