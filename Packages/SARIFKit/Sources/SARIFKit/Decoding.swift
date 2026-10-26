import Foundation

/// Failure of ``SARIFLog/decode(_:maxBytes:allowUnsupportedMembers:)``.
public enum SARIFDecodingError: Error, Sendable, Hashable {
  /// The input exceeds `maxBytes`; the associated value is the input size in bytes.
  case inputTooLarge(Int)
  /// The input has a member this package does not model and would drop on re-encoding.
  /// The associated value is a JSON path such as `$.runs[0].results[3].suppressions`.
  case unsupportedMember(String)
}

extension SARIFLog {
  /// Decodes a SARIF document with a size budget and a losslessness check.
  ///
  /// Only a subset of SARIF is modelled, so decoding then re-encoding can silently drop members
  /// such as `suppressions` or `baselineState`, which may change how a CI gate reads the document.
  /// Unless `allowUnsupportedMembers` is `true`, this throws
  /// ``SARIFDecodingError/unsupportedMember(_:)`` when any JSON object key (or array element) of the
  /// input is missing from the re-encoded model. Plain `JSONDecoder().decode(SARIFLog.self, ...)` is a
  /// lossy subset decode and performs no such check. `null` members are ignored.
  ///
  /// - Parameters:
  ///   - data: UTF-8 JSON.
  ///   - maxBytes: input size budget (default 64 MiB); larger input throws ``SARIFDecodingError/inputTooLarge(_:)``.
  ///   - allowUnsupportedMembers: accept (and drop) unmodelled members.
  public static func decode(
    _ data: Data, maxBytes: Int = 64 << 20, allowUnsupportedMembers: Bool = false
  ) throws -> SARIFLog {
    guard data.count <= maxBytes else { throw SARIFDecodingError.inputTooLarge(data.count) }
    let log = try JSONDecoder().decode(SARIFLog.self, from: data)
    if !allowUnsupportedMembers {
      let input = try JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])
      let output = try JSONSerialization.jsonObject(
        with: log.jsonData(prettyPrinted: false), options: [.fragmentsAllowed])
      if let path = firstMissingPath(input, in: output, at: "$") {
        throw SARIFDecodingError.unsupportedMember(path)
      }
    }
    return log
  }
}

/// First JSON path present in `input` but absent from `output` (arrays compared by index).
private func firstMissingPath(_ input: Any, in output: Any, at path: String) -> String? {
  if let i = input as? [String: Any] {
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
