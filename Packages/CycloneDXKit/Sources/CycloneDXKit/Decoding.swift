import Foundation

/// Failure of ``BOM/decode(_:maxBytes:allowUnsupportedMembers:)``.
public enum CycloneDXDecodingError: Error, Sendable, Hashable {
  /// The input exceeds `maxBytes`; the associated value is the input size in bytes.
  case inputTooLarge(Int)
  /// The input has a member this package does not model and would drop on re-encoding.
  /// The associated value is a JSON path such as `$.vulnerabilities`.
  case unsupportedMember(String)
}

extension BOM {
  /// Decodes a CycloneDX document with a size budget and a losslessness check.
  ///
  /// Only a subset of CycloneDX is modelled, so decoding then re-encoding can silently drop members
  /// such as top-level `vulnerabilities` or nested `components`. Unless `allowUnsupportedMembers`
  /// is `true`, this throws ``CycloneDXDecodingError/unsupportedMember(_:)`` when any JSON object
  /// key (or array element) of the input is missing from the re-encoded model. Plain
  /// `JSONDecoder().decode(BOM.self, ...)` is a lossy subset decode and performs no such check.
  /// `null` members are ignored. The deprecated singleton `evidence.identity` object is accepted.
  ///
  /// - Parameters:
  ///   - data: UTF-8 JSON.
  ///   - maxBytes: input size budget (default 64 MiB); larger input throws ``CycloneDXDecodingError/inputTooLarge(_:)``.
  ///   - allowUnsupportedMembers: accept (and drop) unmodelled members.
  public static func decode(
    _ data: Data, maxBytes: Int = 64 << 20, allowUnsupportedMembers: Bool = false
  ) throws -> BOM {
    guard data.count <= maxBytes else { throw CycloneDXDecodingError.inputTooLarge(data.count) }
    let bom = try JSONDecoder().decode(BOM.self, from: data)
    if !allowUnsupportedMembers {
      let input = try JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])
      let output = try JSONSerialization.jsonObject(
        with: bom.jsonData(prettyPrinted: false), options: [.fragmentsAllowed])
      if let path = firstMissingPath(input, in: output, at: "$") {
        throw CycloneDXDecodingError.unsupportedMember(path)
      }
    }
    return bom
  }
}

/// First JSON path present in `input` but absent from `output` (arrays compared by index).
private func firstMissingPath(_ input: Any, in output: Any, at path: String) -> String? {
  if let i = input as? [String: Any] {
    // A singleton object normalized into a one-element array (evidence.identity).
    if let o = output as? [Any], o.count == 1 {
      return firstMissingPath(input, in: o[0], at: path)
    }
    guard let o = output as? [String: Any] else { return path }
    for key in i.keys.sorted() where !(i[key] is NSNull) {
      guard let ov = o[key] else { return "\(path).\(key)" }
      if let p = firstMissingPath(i[key]!, in: ov, at: "\(path).\(key)") { return p }
    }
  } else if let i = input as? [Any] {
    guard let o = output as? [Any] else { return path }
    for (n, element) in i.enumerated() {
      guard n < o.count else { return "\(path)[\(n)]" }
      if let p = firstMissingPath(element, in: o[n], at: "\(path)[\(n)]") { return p }
    }
  }
  return nil
}
