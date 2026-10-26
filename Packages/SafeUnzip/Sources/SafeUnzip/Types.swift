import Foundation

/// Bounds enforced while opening, reading and extracting an archive.
///
/// Every limit is checked against the central directory when the archive is opened, and the
/// byte limits are checked again against the ACTUAL decompressed bytes while streaming, so a
/// lying header cannot bypass them. Defaults suit iOS `.ipa` files.
public struct ExtractionLimits: Sendable, Hashable {
  /// Maximum number of tree nodes: central-directory entries plus the implicit parent
  /// directories they imply (default 50,000).
  public var maxEntries: Int
  /// Maximum sum of declared uncompressed sizes, and of bytes written by `extract` (default 4 GiB).
  public var maxTotalUncompressedBytes: UInt64
  /// Maximum uncompressed size of a single entry (default 1 GiB).
  public var maxEntryBytes: UInt64
  /// Maximum uncompressed/compressed ratio (default 250). Applied only to entries whose declared
  /// uncompressed size is above 1 MiB.
  public var maxCompressionRatio: UInt64
  /// Maximum path length in UTF-8 bytes (default 1024).
  public var maxPathLength: Int
  /// Maximum number of path components (default 64).
  public var maxPathDepth: Int

  public init(
    maxEntries: Int = 50_000,
    maxTotalUncompressedBytes: UInt64 = 4 << 30,
    maxEntryBytes: UInt64 = 1 << 30,
    maxCompressionRatio: UInt64 = 250,
    maxPathLength: Int = 1024,
    maxPathDepth: Int = 64
  ) {
    self.maxEntries = maxEntries
    self.maxTotalUncompressedBytes = maxTotalUncompressedBytes
    self.maxEntryBytes = maxEntryBytes
    self.maxCompressionRatio = maxCompressionRatio
    self.maxPathLength = maxPathLength
    self.maxPathDepth = maxPathDepth
  }

  /// The default limits described on each property.
  public static let `default` = ExtractionLimits()
}

/// Reasons an archive is rejected or an operation fails. Associated strings are archive paths
/// (normalized, except in ``unsafePath(_:)`` which carries the raw rejected path) or diagnostics.
public enum SafeUnzipError: Error, Sendable, Hashable {
  /// The file cannot be opened as a ZIP (missing, not a regular file, no valid end record).
  case openFailed(String)
  /// The archive is structurally inconsistent (bad offsets, header mismatches, overlapping data,
  /// wrong entry count, corrupt or unterminated deflate stream, ...).
  case malformed(String)
  /// A valid but unsupported feature: encryption, multi-disk archives, unknown compression method.
  case unsupported(String)
  /// More entries (files, directories and implicit parent directories) than
  /// ``ExtractionLimits/maxEntries``; the value is the count reached.
  case tooManyEntries(Int)
  /// Zip-slip, absolute, backslash, drive-prefix, control-character, over-long or over-deep path,
  /// or a case/Unicode-normalization collision or file-versus-directory conflict.
  case unsafePath(String)
  /// Two entries normalize to the same path.
  case duplicatePath(String)
  /// An entry exceeds ``ExtractionLimits/maxEntryBytes`` or a caller-supplied `maxBytes`; the
  /// value is the size seen.
  case entryTooLarge(String, UInt64)
  /// Total exceeds ``ExtractionLimits/maxTotalUncompressedBytes``; the value is the total reached.
  case totalSizeExceeded(UInt64)
  /// Declared ratio exceeds ``ExtractionLimits/maxCompressionRatio``.
  case compressionRatioExceeded(String)
  /// Actual decompressed size differs from the declared size.
  case sizeMismatch(String)
  /// The central-directory CRC-32 does not match the decompressed data.
  case crcMismatch(String)
  /// `read` was asked for a path that is not an entry.
  case entryNotFound(String)
  /// `read` was asked for a directory.
  case notAFile(String)
  /// `extract` destination already exists; it must be created by `extract` itself.
  case destinationExists(String)
  /// Decompression or file-system failure.
  case ioError(String)
}

/// A validated file or directory entry. Symlink entries are never exposed here.
public struct ArchiveEntry: Sendable, Hashable {
  public enum Kind: String, Sendable, Hashable { case file, directory }
  /// Normalized: no leading "./", no trailing "/".
  public let path: String
  public let kind: Kind
  /// Size declared in the central directory (enforced while streaming).
  public let uncompressedSize: UInt64
  public let compressedSize: UInt64
  /// CRC-32 declared in the central directory.
  public let crc32: UInt32
}
