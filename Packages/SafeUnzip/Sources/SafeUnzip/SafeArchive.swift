import Foundation
import ZIPFoundation

#if canImport(Glibc)
  import Glibc
#endif

private let ratioMinSize: UInt64 = 1 << 20

public final class SafeArchive: @unchecked Sendable {
  /// Files and directories only; symlinks are listed in `skippedSymlinks`.
  public let entries: [ArchiveEntry]
  public let skippedSymlinks: [String]
  public let limits: ExtractionLimits

  // ZIPFoundation's Archive owns a shared FILE*, so every access goes through the lock.
  private let lock = NSLock()
  private let archive: Archive
  private let zipEntries: [String: Entry]
  private let byPath: [String: ArchiveEntry]

  public init(url: URL, limits: ExtractionLimits = .default) throws {
    self.limits = limits
    let archive: Archive
    do {
      archive = try Archive(url: url, accessMode: .read)
    } catch {
      throw SafeUnzipError.openFailed("\(error)")
    }
    self.archive = archive

    let declaredCount = Self.declaredEntryCount(url: url)
    var entries: [ArchiveEntry] = []
    var symlinks: [String] = []
    var zipEntries: [String: Entry] = [:]
    var seen = Set<String>()
    var total: UInt64 = 0
    var count = 0

    for zipEntry in archive {
      count += 1
      if count > limits.maxEntries { throw SafeUnzipError.tooManyEntries(count) }
      let path = try Self.normalize(zipEntry.path, limits: limits)
      guard seen.insert(path).inserted else { throw SafeUnzipError.duplicatePath(path) }

      let size = zipEntry.uncompressedSize
      let csize = zipEntry.compressedSize
      if size > limits.maxEntryBytes { throw SafeUnzipError.entryTooLarge(path, size) }
      if size > ratioMinSize, csize == 0 || size / csize > limits.maxCompressionRatio {
        throw SafeUnzipError.compressionRatioExceeded(path)
      }
      total &+= size
      if total < size || total > limits.maxTotalUncompressedBytes {
        throw SafeUnzipError.totalSizeExceeded(total)
      }

      switch zipEntry.type {
      case .symlink:
        symlinks.append(path)
      case .file, .directory:
        let kind: ArchiveEntry.Kind = zipEntry.type == .file ? .file : .directory
        entries.append(
          ArchiveEntry(
            path: path, kind: kind, uncompressedSize: size, compressedSize: csize,
            crc32: zipEntry.checksum))
        zipEntries[path] = zipEntry
      }
    }
    // ZIPFoundation's iterator stops silently on a malformed record; surface that as an error.
    if let declaredCount, declaredCount != count {
      throw SafeUnzipError.openFailed(
        "central directory declares \(declaredCount) entries but \(count) were readable")
    }
    self.entries = entries
    self.skippedSymlinks = symlinks
    self.zipEntries = zipEntries
    self.byPath = Dictionary(uniqueKeysWithValues: entries.map { ($0.path, $0) })
  }

  public func entry(at path: String) -> ArchiveEntry? { byPath[path] }

  public func read(_ path: String, maxBytes: UInt64? = nil) throws -> Data {
    guard let meta = byPath[path], let zipEntry = zipEntries[path] else {
      throw SafeUnzipError.entryNotFound(path)
    }
    guard meta.kind == .file else { throw SafeUnzipError.notAFile(path) }
    let userCap = min(maxBytes ?? .max, limits.maxEntryBytes)
    var out = Data()
    try stream(zipEntry, path: path, declared: meta.uncompressedSize, userCap: userCap) {
      out.append($0)
    }
    return out
  }

  public func extract(to directory: URL) throws {
    let fm = FileManager.default
    var isDir: ObjCBool = false
    let existed = fm.fileExists(atPath: directory.path, isDirectory: &isDir)
    if existed {
      guard isDir.boolValue, (try? fm.contentsOfDirectory(atPath: directory.path))?.isEmpty == true
      else {
        throw SafeUnzipError.destinationNotEmpty(directory.path)
      }
    }
    do {
      try fm.createDirectory(
        at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      try extractContents(to: directory)
    } catch {
      // Do not leave partial output of a rejected archive behind.
      if let names = try? fm.contentsOfDirectory(atPath: directory.path) {
        for name in names {
          try? fm.removeItem(atPath: directory.appendingPathComponent(name).path)
        }
      }
      if !existed { try? fm.removeItem(at: directory) }
      throw error
    }
  }

  // MARK: - Private

  private func extractContents(to directory: URL) throws {
    let fm = FileManager.default
    let root = directory.resolvingSymlinksInPath().standardizedFileURL.path
    var lowered = Set<String>()
    var written: UInt64 = 0

    for meta in entries {
      // APFS/HFS+ ignore case and Unicode normalization, so compare in that folded form.
      guard lowered.insert(meta.path.precomposedStringWithCanonicalMapping.lowercased()).inserted
      else {
        throw SafeUnzipError.unsafePath(meta.path)
      }
      let target = try safeTarget(root: root, path: meta.path)
      switch meta.kind {
      case .directory:
        try mkdir(target)
      case .file:
        try mkdir((target as NSString).deletingLastPathComponent)
        // O_EXCL|O_NOFOLLOW: never write through a symlink or into a file that appeared after validation.
        let fd = open(target, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw SafeUnzipError.ioError("cannot create \(meta.path)") }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        let budget = limits.maxTotalUncompressedBytes - written
        var n: UInt64 = 0
        try stream(
          zipEntries[meta.path]!, path: meta.path, declared: meta.uncompressedSize,
          userCap: limits.maxEntryBytes
        ) {
          chunk in
          n += UInt64(chunk.count)
          if n > budget { throw SafeUnzipError.totalSizeExceeded(written + n) }
          try handle.write(contentsOf: chunk)
        }
        written += n
      case .symlink:
        break
      }
    }
  }

  private func mkdir(_ path: String) throws {
    do {
      try FileManager.default.createDirectory(
        atPath: path, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    } catch { throw SafeUnzipError.ioError("\(error)") }
  }

  /// Joins `path` onto `root`; rejects it if any existing component is a symlink or the result escapes `root`.
  private func safeTarget(root: String, path: String) throws -> String {
    var current = root
    for component in path.split(separator: "/") {
      current += "/" + component
      let type =
        try? FileManager.default.attributesOfItem(atPath: current)[.type] as? FileAttributeType
      if type == .typeSymbolicLink { throw SafeUnzipError.unsafePath(path) }
    }
    guard current.hasPrefix(root + "/") else { throw SafeUnzipError.unsafePath(path) }
    return current
  }

  /// Streams an entry and aborts as soon as the ACTUAL bytes exceed the declared size or `userCap`.
  private func stream(
    _ zipEntry: Entry, path: String, declared: UInt64, userCap: UInt64,
    consumer: (Data) throws -> Void
  ) throws {
    lock.lock()
    defer { lock.unlock() }
    var total: UInt64 = 0
    let crc: UInt32
    do {
      // ZIPFoundation only verifies CRC32 in its file-extraction helper, so compare it here.
      crc = try archive.extract(zipEntry) { chunk in
        total += UInt64(chunk.count)
        if total > declared { throw SafeUnzipError.sizeMismatch(path) }
        if total > userCap { throw SafeUnzipError.entryTooLarge(path, total) }
        try consumer(chunk)
      }
    } catch let error as SafeUnzipError {
      throw error
    } catch {
      throw SafeUnzipError.ioError("\(error)")
    }
    if total != declared { throw SafeUnzipError.sizeMismatch(path) }
    if crc != zipEntry.checksum { throw SafeUnzipError.ioError("CRC32 mismatch: \(path)") }
  }

  private static func normalize(_ raw: String, limits: ExtractionLimits) throws -> String {
    let fail = SafeUnzipError.unsafePath(raw)
    if raw.isEmpty || raw.hasPrefix("/") || raw.contains("\\")
      || raw.utf8.count > limits.maxPathLength
    {
      throw fail
    }
    if raw.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }) { throw fail }
    var parts = raw.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
    if parts.last == "" { parts.removeLast() }  // directory entries end with one "/"
    if parts.contains(where: { $0.isEmpty || $0 == ".." }) { throw fail }
    parts.removeAll { $0 == "." }
    if parts.isEmpty || parts.count > limits.maxPathDepth { throw fail }
    let first = Array(parts[0].utf8)
    if first.count >= 2, first[1] == 0x3A,
      (0x41...0x5A).contains(first[0]) || (0x61...0x7A).contains(first[0])
    {
      throw fail  // Windows drive prefix
    }
    return parts.joined(separator: "/")
  }

  /// Reads the entry count from the EOCD record; nil for ZIP64 or when it cannot be found.
  private static func declaredEntryCount(url: URL) -> Int? {
    guard let h = try? FileHandle(forReadingFrom: url) else { return nil }
    defer { try? h.close() }
    guard let end = try? h.seekToEnd(), end >= 22 else { return nil }
    let window = min(end, 22 + 65535)
    guard (try? h.seek(toOffset: end - window)) != nil,
      let tail = try? h.read(upToCount: Int(window))
    else {
      return nil
    }
    let b = [UInt8](tail)
    var i = b.count - 22
    while i >= 0 {
      if b[i] == 0x50, b[i + 1] == 0x4b, b[i + 2] == 0x05, b[i + 3] == 0x06 {
        let n = Int(b[i + 10]) | Int(b[i + 11]) << 8
        return n == 0xFFFF ? nil : n
      }
      i -= 1
    }
    return nil
  }
}
