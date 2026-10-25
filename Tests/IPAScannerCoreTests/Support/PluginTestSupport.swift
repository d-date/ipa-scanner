import Foundation
import MachOFixtures

@testable import IPAScannerCore

/// Runs one plugin against a synthetic IPA.
func run(_ plugin: any ScannerPlugin, _ builder: IPABuilder) throws -> PluginResult {
  let context = try ScanContext(ipaPath: try builder.write())
  return plugin.scan(context)
}

/// Full report JSON for a single plugin, used to assert that raw secrets never reach a report.
func reportJSON(_ plugin: any ScannerPlugin, _ builder: IPABuilder) throws -> String {
  let report = try Scanner(plugins: [plugin]).scan(ipa: try builder.write())
  return String(decoding: try report.jsonData(), as: UTF8.self)
}

func plistXML(_ dict: [String: Any]) -> String {
  let data =
    (try? PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0))
    ?? Data()
  return String(decoding: data, as: UTF8.self)
}

func binaryPlist(_ dict: [String: Any]) -> Data {
  (try? PropertyListSerialization.data(fromPropertyList: dict, format: .binary, options: 0))
    ?? Data()
}

extension PluginResult {
  func finding(_ id: String) -> Finding? { findings.first { $0.id == id } }
  func findings(_ id: String) -> [Finding] { findings.filter { $0.id == id } }
  func check(_ name: String) -> CheckRecord? { checks.first { $0.check == name } }
}

/// Main executable with the hardened ObjC symbol set and a signature, tweakable per test.
func hardenedImage(_ tweak: (inout TestImage) -> Void = { _ in }) -> TestImage {
  var img = TestImage()
  img.symbols = TestImage.hardenedSymbols
  img.signature = sampleSignature()
  tweak(&img)
  return img
}

func ipa(main: Data, _ configure: (inout IPABuilder) -> Void = { _ in }) -> IPABuilder {
  var b = IPABuilder()
  b.add("Demo", main)
  configure(&b)
  return b
}

func utf8(_ s: String) -> Data { Data(s.utf8) }
