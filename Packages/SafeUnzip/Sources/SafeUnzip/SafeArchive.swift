import Foundation

#if canImport(Glibc)
  import Glibc
#elseif canImport(Musl)
  import Musl
#endif

/// Entries at or below this declared size are exempt from the compression-ratio check
/// (tiny entries legitimately compress very well).
private let ratioCheckThreshold: UInt64 = 1 << 20
/// Permissions for extracted directories and files.
private let extractedDirectoryMode: mode_t = 0o700
private let extractedFileMode: mode_t = 0o600

/// A ZIP archive whose whole structure has been validated at open time.
///
/// Opening parses the (ZIP64) end record, the complete central directory and every local header,
/// and throws a ``SafeUnzipError`` for unsafe or colliding paths, limit violations, inconsistent
/// headers, overlapping data and unsupported features. ``read(_:maxBytes:)`` and
/// ``extract(to:)`` additionally enforce the declared size, the limits and the central-directory
/// CRC-32 against the ACTUAL decompressed bytes. Symlink entries are never followed or created.
///
/// Instances are immutable and safe to share across threads: every read uses its own `pread`
/// calls and decompression state, so concurrent reads and extractions run independently.
public final class SafeArchive: Sendable {
  /// Files and directories in archive order; symlinks are listed in ``skippedSymlinks``.
  public let entries: [ArchiveEntry]
  /// Normalized paths of symlink entries, which are never exposed, read or extracted.
  public let skippedSymlinks: [String]
  public let limits: ExtractionLimits

  private let file: FileSource
  private let records: [String: Record]

  private struct Record {
    var entry: ArchiveEntry
    var central: CentralRecord
    var dataStart: UInt64
  }

  /// Opens and validates the archive at `url`.
  public init(url: URL, limits: ExtractionLimits = .default) throws {
    self.limits = limits
    let file = try FileSource(url: url)
    self.file = file

    let location = try ZipParser.locateCentralDirectory(file)
    let central = try ZipParser.readCentralDirectory(file, location, limits: limits)

    // Per-entry and cumulative limits, duplicates.
    var seen = Set<String>()
    var total: UInt64 = 0
    for record in central {
      guard seen.insert(record.path).inserted else {
        throw SafeUnzipError.duplicatePath(record.path)
      }
      let size = record.uncompressedSize
      if size > limits.maxEntryBytes { throw SafeUnzipError.entryTooLarge(record.path, size) }
      total &+= size
      if total < size || total > limits.maxTotalUncompressedBytes {
        throw SafeUnzipError.totalSizeExceeded(total)
      }
    }
    try ZipNamespace.validate(central.map { ($0.path, $0.isDirectory) }, limits: limits)

    // Local headers and data ranges; ranges must be disjoint so each compressed byte is
    // accounted to one entry only.
    var ranges: [Range<UInt64>] = []
    var starts: [UInt64] = []
    for record in central {
      let range = try ZipParser.validateLocalHeader(file, record, cdStart: location.offset)
      ranges.append(range)
      starts.append(range.upperBound - record.compressedSize)
    }
    try ZipParser.rejectOverlaps(ranges)
    for record in central where record.uncompressedSize > ratioCheckThreshold {
      let compressed = record.compressedSize
      if compressed == 0 || record.uncompressedSize / compressed > limits.maxCompressionRatio {
        throw SafeUnzipError.compressionRatioExceeded(record.path)
      }
    }

    var entries: [ArchiveEntry] = []
    var symlinks: [String] = []
    var records: [String: Record] = [:]
    for (record, dataStart) in zip(central, starts) {
      if record.isSymlink {
        symlinks.append(record.path)
        continue
      }
      let entry = ArchiveEntry(
        path: record.path, kind: record.isDirectory ? .directory : .file,
        uncompressedSize: record.uncompressedSize, compressedSize: record.compressedSize,
        crc32: record.crc32)
      entries.append(entry)
      records[record.path] = Record(entry: entry, central: record, dataStart: dataStart)
    }
    self.entries = entries
    self.skippedSymlinks = symlinks
    self.records = records
  }

  /// The entry at a normalized path (as in ``ArchiveEntry/path``), or nil.
  public func entry(at path: String) -> ArchiveEntry? { records[path]?.entry }

  /// Decompresses a file entry into memory.
  ///
  /// Never produces more than `min(maxBytes, limits.maxEntryBytes)` bytes and aborts as soon as
  /// the actual size exceeds the declared size. Verifies the central-directory CRC-32.
  /// - Throws: ``SafeUnzipError/entryNotFound(_:)``, ``SafeUnzipError/notAFile(_:)``,
  ///   ``SafeUnzipError/entryTooLarge(_:_:)``, ``SafeUnzipError/sizeMismatch(_:)``,
  ///   ``SafeUnzipError/crcMismatch(_:)``, ``SafeUnzipError/malformed(_:)`` or
  ///   ``SafeUnzipError/ioError(_:)``.
  public func read(_ path: String, maxBytes: UInt64? = nil) throws -> Data {
    guard let record = records[path] else { throw SafeUnzipError.entryNotFound(path) }
    guard record.entry.kind == .file else { throw SafeUnzipError.notAFile(path) }
    let cap = min(maxBytes ?? .max, limits.maxEntryBytes)
    let declared = record.entry.uncompressedSize
    if declared > cap { throw SafeUnzipError.entryTooLarge(path, declared) }
    var out = Data()
    out.reserveCapacity(Int(min(declared, 1 << 20)))
    try Decompressor.stream(file, record.central, dataStart: record.dataStart, cap: cap) {
      out.append(contentsOf: $0)
    }
    return out
  }

  /// Extracts every file and directory into a NEW directory `directory`.
  ///
  /// `directory` must not exist (``SafeUnzipError/destinationExists(_:)``) and its parent must;
  /// `extract` creates it with mode `0700`. Its ancestors are caller-chosen and trusted: they are
  /// resolved by the operating system as usual. Everything below is created relative to
  /// directory file descriptors (`mkdirat`, `openat` with `O_NOFOLLOW`; files with
  /// `O_CREAT|O_EXCL`, mode `0600`), so no symlink planted during extraction can redirect writes
  /// outside the destination. Writing stops when the actual bytes exceed
  /// ``ExtractionLimits/maxTotalUncompressedBytes``. On failure exactly the items this call
  /// created are removed, followed by the destination itself. Rollback is best-effort (see the README): an item whose
  /// (device, inode) identity changed meanwhile is left alone and named in the thrown error.
  public func extract(to directory: URL) throws {
    let destination = directory.path
    guard mkdir(destination, extractedDirectoryMode) == 0 else {
      if errno == EEXIST { throw SafeUnzipError.destinationExists(destination) }
      throw SafeUnzipError.ioError(
        "cannot create \(destination): \(String(cString: strerror(errno)))")
    }
    let root = open(destination, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    guard root >= 0 else {
      rmdir(destination)
      throw SafeUnzipError.ioError("cannot open \(destination)")
    }
    var tree = ExtractionTree(root: root)
    do {
      var written: UInt64 = 0
      for entry in entries {
        let components = entry.path.split(separator: "/").map(String.init)
        switch entry.kind {
        case .directory:
          try tree.withDirectory(components) { _ in }
        case .file:
          written += try writeFile(entry, components: components, tree: &tree, written: written)
        }
      }
    } catch {
      let replaced = tree.rollback()
      close(root)
      rmdir(destination)  // only succeeds while empty, i.e. when it holds nothing but our items
      if !replaced.isEmpty {
        throw SafeUnzipError.ioError(
          "\(error); left in place because replaced during extraction: "
            + replaced.reversed().joined(separator: ", "))
      }
      throw error
    }
    close(root)
  }

  private func writeFile(
    _ entry: ArchiveEntry, components: [String], tree: inout ExtractionTree, written: UInt64
  ) throws -> UInt64 {
    guard let record = records[entry.path], let name = components.last else {
      throw SafeUnzipError.entryNotFound(entry.path)
    }
    let budget = limits.maxTotalUncompressedBytes - written
    var count: UInt64 = 0
    try tree.createFile(components) { fd in
      try Decompressor.stream(
        file, record.central, dataStart: record.dataStart, cap: limits.maxEntryBytes
      ) { chunk in
        count += UInt64(chunk.count)
        if count > budget { throw SafeUnzipError.totalSizeExceeded(written + count) }
        try writeAll(fd, chunk, name: name)
      }
    }
    return count
  }
}

private func writeAll(_ fd: Int32, _ chunk: UnsafeRawBufferPointer, name: String) throws {
  var done = 0
  while done < chunk.count {
    let n = write(fd, chunk.baseAddress! + done, chunk.count - done)
    if n < 0 {
      if errno == EINTR { continue }
      throw SafeUnzipError.ioError("cannot write \(name): \(String(cString: strerror(errno)))")
    }
    done += n
  }
}

/// Device and inode of a file system object created by an extraction.
struct FileID: Hashable {
  var dev: UInt64
  var ino: UInt64

  init(_ st: stat) {
    dev = UInt64(truncatingIfNeeded: st.st_dev)
    ino = UInt64(truncatingIfNeeded: st.st_ino)
  }

  init?(fd: Int32) {
    var st = stat()
    guard fstat(fd, &st) == 0 else { return nil }
    self.init(st)
  }
}

/// Directory tree under a destination root, manipulated only through directory descriptors.
/// Remembers every item it created, with its (device, inode) identity, so a failure removes
/// exactly those and nothing another process swapped in under the same name.
struct ExtractionTree {
  let root: Int32
  private var created: [(components: [String], isDirectory: Bool, id: FileID)] = []
  /// Directories created so far by the raw UTF-8 bytes of their path: `String` equality is
  /// canonical and would conflate byte-different spellings that the file system keeps apart.
  private var createdDirectories: [[UInt8]: FileID] = [:]

  init(root: Int32) { self.root = root }

  private static func failure(_ what: String) -> SafeUnzipError {
    SafeUnzipError.ioError("\(what): \(String(cString: strerror(errno)))")
  }

  /// Creates (if needed) and opens each directory of `components`, handing the last to `body`.
  mutating func withDirectory<T>(_ components: [String], _ body: (Int32) throws -> T) throws -> T {
    var current = root
    var key: [UInt8] = []
    defer { if current != root { close(current) } }
    for (depth, component) in components.enumerated() {
      key.append(UInt8(ascii: "/"))
      key.append(contentsOf: component.utf8)
      let isNew = createdDirectories[key] == nil
      if isNew {
        guard mkdirat(current, component, extractedDirectoryMode) == 0 else {
          throw Self.failure("cannot create directory \(String(decoding: key, as: UTF8.self))")
        }
      }
      let next = openat(current, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0)
      guard next >= 0 else {
        throw Self.failure("cannot open directory \(String(decoding: key, as: UTF8.self))")
      }
      if isNew, let id = FileID(fd: next) {
        created.append((Array(components[...depth]), true, id))
        createdDirectories[key] = id
      }
      if current != root { close(current) }
      current = next
    }
    return try body(current)
  }

  /// Creates a new regular file at `components` and hands its descriptor to `body`.
  mutating func createFile(_ components: [String], _ body: (Int32) throws -> Void) throws {
    let parents = Array(components.dropLast())
    guard let name = components.last else { return }
    let (fd, id): (Int32, FileID?) = try withDirectory(parents) { parent in
      let fd = openat(
        parent, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, extractedFileMode)
      guard fd >= 0 else {
        throw Self.failure("cannot create \(components.joined(separator: "/"))")
      }
      return (fd, FileID(fd: fd))
    }
    defer { close(fd) }
    if let id { created.append((components, false, id)) }
    try body(fd)
  }

  /// Best-effort removal of everything created, newest first (never follows symlinks).
  ///
  /// Each item is unlinked only if `fstatat(AT_SYMLINK_NOFOLLOW)` still reports the identity
  /// recorded at creation (a parent directory is checked the same way while walking down);
  /// anything else was replaced concurrently, is left alone and is returned as a path.
  /// A small window between that check and the `unlinkat` remains, so this is not a defence
  /// against a concurrent writer of the same user.
  mutating func rollback() -> [String] {
    var replaced: [String] = []
    for item in created.reversed() {
      guard let name = item.components.last else { continue }
      var dir = root
      var ok = true
      var key: [UInt8] = []
      for component in item.components.dropLast() {
        key.append(UInt8(ascii: "/"))
        key.append(contentsOf: component.utf8)
        let next = openat(dir, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0)
        if dir != root { close(dir) }
        guard next >= 0 else {
          dir = root
          ok = false
          break
        }
        dir = next
        if FileID(fd: next) != createdDirectories[key] {
          ok = false
          break
        }
      }
      if ok {
        var st = stat()
        if fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) == 0 {
          if FileID(st) == item.id {
            unlinkat(dir, name, item.isDirectory ? AT_REMOVEDIR : 0)
          } else {
            replaced.append(item.components.joined(separator: "/"))
          }
        }  // already gone: nothing to remove
      } else {
        replaced.append(item.components.joined(separator: "/"))
      }
      if dir != root { close(dir) }
    }
    created.removeAll()
    createdDirectories.removeAll()
    return replaced
  }
}
