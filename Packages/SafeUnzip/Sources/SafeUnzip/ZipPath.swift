import Foundation

/// Path validation and normalization for archive entry names.
enum ZipPath {
  /// Returns the normalized form of `raw` or throws ``SafeUnzipError/unsafePath(_:)``.
  ///
  /// Rejects empty, absolute, backslash-containing, control-character, over-long, over-deep paths,
  /// `..` and empty components, and Windows drive prefixes. A leading `./` and a single trailing
  /// `/` (directory entry) are removed.
  static func normalize(_ raw: String, limits: ExtractionLimits) throws -> String {
    let fail = SafeUnzipError.unsafePath(raw)
    if raw.isEmpty || raw.hasPrefix("/") || raw.contains("\\")
      || raw.utf8.count > limits.maxPathLength
    {
      throw fail
    }
    if raw.unicodeScalars.contains(where: isControl) { throw fail }
    var parts = raw.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
    if parts.last == "" { parts.removeLast() }  // directory entries end with one "/"
    if parts.contains(where: { $0.isEmpty || $0 == ".." }) { throw fail }
    parts.removeAll { $0 == "." }
    if parts.isEmpty || parts.count > limits.maxPathDepth { throw fail }
    if hasDrivePrefix(parts[0]) { throw fail }
    return parts.joined(separator: "/")
  }

  private static func isControl(_ scalar: Unicode.Scalar) -> Bool {
    scalar.value < 0x20 || scalar.value == 0x7F
  }

  /// `X:` where X is an ASCII letter.
  private static func hasDrivePrefix(_ component: String) -> Bool {
    let bytes = Array(component.utf8.prefix(2))
    guard bytes.count == 2, bytes[1] == UInt8(ascii: ":") else { return false }
    return (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(bytes[0])
      || (UInt8(ascii: "a")...UInt8(ascii: "z")).contains(bytes[0])
  }
}

/// Checks the directory tree implied by all entry paths, as one file system would see it.
///
/// Every path and every implicit parent directory becomes a node keyed by its case- and
/// Unicode-normalization-folded form (APFS/HFS+ semantics, applied on all platforms). Two
/// different spellings of one key (`A/x` + `a/y`) and file-versus-directory conflicts (`A` file +
/// `a/b`) are rejected, so `read` and `extract` always agree. The node count is capped by
/// ``ExtractionLimits/maxEntries``.
enum ZipNamespace {
  private struct Node {
    var spelling: String
    var isDirectory: Bool
  }

  static func validate(_ paths: [(path: String, isDirectory: Bool)], limits: ExtractionLimits)
    throws
  {
    var nodes: [String: Node] = [:]
    for (path, isDirectory) in paths {
      var key = ""
      var spelling = ""
      let components = path.split(separator: "/")
      for (index, component) in components.enumerated() {
        key += "/" + component.precomposedStringWithCanonicalMapping.lowercased()
        spelling += "/" + component
        let needsDirectory = index < components.count - 1 || isDirectory
        if let node = nodes[key] {
          guard node.spelling == spelling, node.isDirectory == needsDirectory else {
            throw SafeUnzipError.unsafePath(path)
          }
        } else {
          nodes[key] = Node(spelling: spelling, isDirectory: needsDirectory)
          if nodes.count > limits.maxEntries { throw SafeUnzipError.tooManyEntries(nodes.count) }
        }
      }
    }
  }
}
