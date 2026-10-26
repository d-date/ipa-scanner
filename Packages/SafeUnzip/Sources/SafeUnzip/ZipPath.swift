import Foundation

/// Path validation and normalization for archive entry names.
enum ZipPath {
  /// Returns the normalized form of `raw` or throws ``SafeUnzipError/unsafePath(_:)``.
  ///
  /// Rejects empty, absolute, backslash-containing, control-character, over-long, over-deep paths,
  /// `..` and empty components, and Windows drive prefixes. A leading `./` and a single trailing
  /// `/` (directory entry) are removed. Also rejects Unicode default-ignorable code points
  /// (zero-width and bidi controls, variation selectors, soft hyphen, tag characters, ...).
  static func normalize(_ raw: String, limits: ExtractionLimits) throws -> String {
    let fail = SafeUnzipError.unsafePath(raw)
    if raw.isEmpty || raw.hasPrefix("/") || raw.contains("\\")
      || raw.utf8.count > limits.maxPathLength
    {
      throw fail
    }
    if raw.unicodeScalars.contains(where: { isControl($0) || isDefaultIgnorable($0) }) {
      throw fail
    }
    var parts = raw.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
    if parts.last == "" { parts.removeLast() }  // directory entries end with one "/"
    // A "/" followed by a combining mark is one Character, so it survives the split above.
    if parts.contains(where: { $0.isEmpty || $0 == ".." || $0.utf8.contains(UInt8(ascii: "/")) }) {
      throw fail
    }
    parts.removeAll { $0 == "." }
    if parts.isEmpty || parts.count > limits.maxPathDepth { throw fail }
    if hasDrivePrefix(parts[0]) { throw fail }
    return parts.joined(separator: "/")
  }

  private static func isControl(_ scalar: Unicode.Scalar) -> Bool {
    scalar.value < 0x20 || scalar.value == 0x7F
  }

  /// Code points HFS+/APFS ignore (or that render invisibly) when comparing names, so `ab` and
  /// `a<U+200C>b` could name one file: the Unicode default-ignorable set.
  private static func isDefaultIgnorable(_ scalar: Unicode.Scalar) -> Bool {
    switch scalar.value {
    case 0x00AD, 0x034F, 0x061C, 0x115F...0x1160, 0x17B4...0x17B5, 0x180B...0x180F,
      0x200B...0x200F, 0x202A...0x202E, 0x2060...0x206F, 0x3164, 0xFE00...0xFE0F, 0xFEFF,
      0xFFA0, 0x1BCA0...0x1BCA3, 0x1D173...0x1D17A, 0xE0000...0xE0FFF:
      return true
    default:
      return false
    }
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
/// `a/b`) are rejected, as are spellings whose UTF-8 bytes differ although their folded keys are
/// equal (`\u{E9}/x` + `e\u{301}/y`), so `read` and `extract` always agree. The node count is capped by
/// ``ExtractionLimits/maxEntries``.
enum ZipNamespace {
  private struct Node {
    var spelling: [UInt8]
    var isDirectory: Bool
  }

  static func validate(_ paths: [(path: String, isDirectory: Bool)], limits: ExtractionLimits)
    throws
  {
    var nodes: [String: Node] = [:]
    for (path, isDirectory) in paths {
      var key = ""
      var spelling: [UInt8] = []
      let components = path.split(separator: "/")
      for (index, component) in components.enumerated() {
        key += "/" + component.precomposedStringWithCanonicalMapping.lowercased()
        spelling.append(UInt8(ascii: "/"))
        spelling.append(contentsOf: component.utf8)
        let needsDirectory = index < components.count - 1 || isDirectory
        if let node = nodes[key] {
          // Byte-wise: String == is canonical and would accept "\u{E9}" for "e\u{301}".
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
