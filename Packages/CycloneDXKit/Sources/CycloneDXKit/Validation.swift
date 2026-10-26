import Foundation

extension BOM {
  /// Maximum number of diagnostics returned by ``validate()``.
  public static let maxDiagnostics = 1000

  /// Cheap structural checks: format/version constants, serial number shape (when present),
  /// `metadata.timestamp` as ISO 8601 date-time, non-empty names, unique `bom-ref`s, hash length and
  /// hex, license id/name (an `id` is checked for SPDX-id *syntax* only, `^[A-Za-z0-9.+-]+$`, not
  /// against the SPDX license list), confidence ranges, and dependency references (unknown refs,
  /// duplicate nodes, duplicate `dependsOn` entries). Output is capped at ``maxDiagnostics`` entries,
  /// followed by one truncation marker. This is NOT a full JSON-schema validation; use a schema
  /// validator for that.
  /// - Returns: human-readable problems; empty when none were found.
  public func validate() -> [String] {
    var d = Diagnostics()
    if bomFormat != Self.format {
      d.add("bomFormat must be \(Self.format), got \"\(bomFormat)\"")
    }
    if specVersion != Self.specification {
      d.add("specVersion must be \(Self.specification), got \"\(specVersion)\"")
    }
    if let serialNumber, !Self.isValidSerialNumber(serialNumber) {
      d.add("serialNumber must be urn:uuid:<lowercase UUID>, got \"\(serialNumber)\"")
    }
    if version < 1 { d.add("version must be >= 1, got \(version)") }
    if let ts = metadata?.timestamp, !Self.isValidTimestamp(ts) {
      d.add("metadata.timestamp must be an ISO 8601 date-time, got \"\(ts)\"")
    }

    var refs = Set<String>()
    for (i, c) in (components ?? []).enumerated() {
      validate(component: c, at: "components[\(i)]", refs: &refs, problems: &d)
    }
    if let c = metadata?.component {
      validate(component: c, at: "metadata.component", refs: &refs, problems: &d)
    }
    for (i, c) in (metadata?.tools?.components ?? []).enumerated() {
      validate(component: c, at: "metadata.tools.components[\(i)]", refs: &refs, problems: &d)
    }
    var nodes = Set<String>()
    for (n, dep) in (dependencies ?? []).enumerated() {
      if !refs.contains(dep.ref) {
        d.add("dependencies[\(n)]: ref \"\(dep.ref)\" does not match any bom-ref")
      }
      if !nodes.insert(dep.ref).inserted {
        d.add("dependencies[\(n)]: duplicate dependency node \"\(dep.ref)\"")
      }
      var targets = Set<String>()
      for target in dep.dependsOn ?? [] {
        if !refs.contains(target) {
          d.add("dependencies[\(n)]: dependsOn \"\(target)\" does not match any bom-ref")
        }
        if !targets.insert(target).inserted {
          d.add("dependencies[\(n)]: duplicate dependsOn entry \"\(target)\"")
        }
      }
    }
    return d.result
  }

  /// Collects diagnostics up to ``maxDiagnostics``.
  private struct Diagnostics {
    var items: [String] = []
    var truncated = false
    var result: [String] { truncated ? items + ["... more problems truncated"] : items }
    mutating func add(_ s: String) {
      if items.count < BOM.maxDiagnostics { items.append(s) } else { truncated = true }
    }
  }

  private static func isValidTimestamp(_ s: String) -> Bool {
    let plain = ISO8601DateFormatter()
    let fractional = ISO8601DateFormatter()
    fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return plain.date(from: s) != nil || fractional.date(from: s) != nil
  }

  private func validate(
    component c: Component, at: String, refs: inout Set<String>, problems: inout Diagnostics
  ) {
    if c.name.isEmpty { problems.add("\(at): name must not be empty") }
    if let ref = c.bomRef {
      if ref.isEmpty {
        problems.add("\(at): bom-ref must not be empty")
      } else if !refs.insert(ref).inserted {
        problems.add("\(at): duplicate bom-ref \"\(ref)\"")
      }
    }
    for (h, hash) in (c.hashes ?? []).enumerated() {
      let isHex = hash.content.utf8.allSatisfy {
        ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) || ($0 >= 0x41 && $0 <= 0x46)
      }
      if hash.content.count != hash.alg.hexLength || !isHex {
        problems.add(
          "\(at).hashes[\(h)]: \(hash.alg.rawValue) content must be \(hash.alg.hexLength) hex characters"
        )
      }
    }
    for (l, choice) in (c.licenses ?? []).enumerated() {
      let lic = choice.license
      if (lic.id == nil) == (lic.name == nil) {
        problems.add("\(at).licenses[\(l)]: exactly one of license.id or license.name is required")
      }
      // Syntax only; membership in the SPDX license list is not checked.
      if let id = lic.id,
        id.isEmpty
          || !id.utf8.allSatisfy({
            ($0 >= 0x30 && $0 <= 0x39) || ($0 | 0x20 >= 0x61 && $0 | 0x20 <= 0x7A) || $0 == 0x2E
              || $0 == 0x2B || $0 == 0x2D
          })
      {
        problems.add("\(at).licenses[\(l)]: license.id \"\(id)\" is not valid SPDX id syntax")
      }
    }
    for (n, identity) in (c.evidence?.identity ?? []).enumerated() {
      if let v = identity.confidence, !(0...1).contains(v) {
        problems.add("\(at).evidence.identity[\(n)]: confidence \(v) is outside 0...1")
      }
      for (m, method) in (identity.methods ?? []).enumerated()
      where !(0...1).contains(method.confidence) {
        problems.add(
          "\(at).evidence.identity[\(n)].methods[\(m)]: confidence \(method.confidence) is outside 0...1"
        )
      }
    }
  }

  private static func isValidSerialNumber(_ s: String) -> Bool {
    guard s.hasPrefix("urn:uuid:") else { return false }
    let uuid = String(s.dropFirst("urn:uuid:".count))
    return UUID(uuidString: uuid) != nil && uuid == uuid.lowercased()
  }
}
