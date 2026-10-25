import Foundation

public struct ExtractionLimits: Sendable {
  public var maxEntries: Int
  public var maxTotalUncompressedBytes: UInt64
  public var maxEntryBytes: UInt64
  /// Applied only to entries whose declared uncompressed size is above 1 MiB.
  public var maxCompressionRatio: UInt64
  public var maxPathLength: Int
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

  public static let `default` = ExtractionLimits()
}

public enum SafeUnzipError: Error, Equatable {
  case openFailed(String)
  case tooManyEntries(Int)
  case unsafePath(String)
  case duplicatePath(String)
  case entryTooLarge(String, UInt64)
  case totalSizeExceeded(UInt64)
  case compressionRatioExceeded(String)
  case sizeMismatch(String)
  case entryNotFound(String)
  case notAFile(String)
  case destinationNotEmpty(String)
  case ioError(String)
}

public struct ArchiveEntry: Sendable, Hashable {
  public enum Kind: String, Sendable { case file, directory, symlink }
  /// Normalized: no leading "./", no trailing "/".
  public let path: String
  public let kind: Kind
  public let uncompressedSize: UInt64
  public let compressedSize: UInt64
  public let crc32: UInt32

  public init(
    path: String, kind: Kind, uncompressedSize: UInt64, compressedSize: UInt64, crc32: UInt32
  ) {
    self.path = path
    self.kind = kind
    self.uncompressedSize = uncompressedSize
    self.compressedSize = compressedSize
    self.crc32 = crc32
  }
}
