import Foundation

private let marker16: UInt16 = 0xFFFF
private let marker32: UInt32 = 0xFFFF_FFFF
private let centralHeaderSize = 46
private let localHeaderSize = 30
private let eocdSize = 22
private let maxCommentSize = 65535

/// Location and size of the central directory, from the (ZIP64) end-of-central-directory record.
struct CentralDirectoryLocation {
  var entryCount: UInt64
  var offset: UInt64
  var size: UInt64
}

/// One central-directory entry with every ZIP64 marker already resolved.
struct CentralRecord {
  var path: String
  var rawName: [UInt8]
  var isDirectory: Bool
  var isSymlink: Bool
  var method: UInt16
  var crc32: UInt32
  var compressedSize: UInt64
  var uncompressedSize: UInt64
  var localOffset: UInt64
}

enum ZipParser {
  // MARK: End of central directory

  static func locateCentralDirectory(_ file: FileSource) throws -> CentralDirectoryLocation {
    guard file.size >= UInt64(eocdSize) else {
      throw SafeUnzipError.openFailed("file is too small to be a ZIP archive")
    }
    let window = min(file.size, UInt64(eocdSize + maxCommentSize))
    let base = file.size - window
    let tail = try file.read(at: base, count: Int(window))

    // The last signature whose comment length reaches exactly the end of the file.
    var found: Int?
    var i = tail.count - eocdSize
    while i >= 0 {
      if tail.u32(i) == 0x0605_4B50, i + eocdSize + Int(tail.u16(i + 20)) == tail.count {
        found = i
        break
      }
      i -= 1
    }
    guard let at = found else {
      throw SafeUnzipError.openFailed("no end-of-central-directory record (not a ZIP archive)")
    }
    let eocdPosition = base + UInt64(at)
    let disk = tail.u16(at + 4)
    let cdDisk = tail.u16(at + 6)
    let entriesOnDisk = tail.u16(at + 8)
    let total = tail.u16(at + 10)
    let cdSize = tail.u32(at + 12)
    let cdOffset = tail.u32(at + 16)

    let needsZip64 =
      disk == marker16 || cdDisk == marker16 || entriesOnDisk == marker16 || total == marker16
      || cdSize == marker32 || cdOffset == marker32
    var location = CentralDirectoryLocation(
      entryCount: UInt64(total), offset: UInt64(cdOffset), size: UInt64(cdSize))
    var limit = eocdPosition

    if needsZip64 {
      let z = try zip64Record(file, eocdPosition: eocdPosition)
      // Fields that are not markers must agree with the ZIP64 record.
      func agrees<T: BinaryInteger>(_ value: T, _ marker: T, _ wide: UInt64) -> Bool {
        value == marker || UInt64(value) == wide
      }
      guard agrees(disk, marker16, UInt64(z.disk)), agrees(cdDisk, marker16, UInt64(z.cdDisk)),
        agrees(entriesOnDisk, marker16, z.entriesOnDisk), agrees(total, marker16, z.total),
        agrees(cdSize, marker32, z.cdSize), agrees(cdOffset, marker32, z.cdOffset),
        z.disk == 0, z.cdDisk == 0, z.entriesOnDisk == z.total
      else {
        throw SafeUnzipError.unsupported("multi-disk or inconsistent ZIP64 end record")
      }
      location = CentralDirectoryLocation(
        entryCount: z.total, offset: z.cdOffset, size: z.cdSize)
      limit = z.position
    } else if disk != 0 || cdDisk != 0 {
      throw SafeUnzipError.unsupported("multi-disk archives are not supported")
    } else if entriesOnDisk != total {
      throw SafeUnzipError.malformed("entry counts of the end record disagree")
    }

    let end = try location.offset.plus(location.size, "central directory range")
    guard end <= limit else {
      throw SafeUnzipError.malformed(
        "central directory lies outside the file or overlaps the end record")
    }
    let (minimum, overflow) = location.entryCount.multipliedReportingOverflow(
      by: UInt64(centralHeaderSize))
    guard !overflow, minimum <= location.size else {
      throw SafeUnzipError.malformed("central directory is too small for the declared entry count")
    }
    return location
  }

  private struct Zip64End {
    var position: UInt64
    var disk: UInt32
    var cdDisk: UInt32
    var entriesOnDisk: UInt64
    var total: UInt64
    var cdSize: UInt64
    var cdOffset: UInt64
  }

  private static func zip64Record(_ file: FileSource, eocdPosition: UInt64) throws -> Zip64End {
    let missing = SafeUnzipError.openFailed("ZIP64 marker without a valid ZIP64 end record")
    guard eocdPosition >= 20 else { throw missing }
    let locatorPosition = eocdPosition - 20
    let locator = try file.read(at: locatorPosition, count: 20)
    guard locator.u32(0) == 0x0706_4B50, locator.u32(4) == 0, locator.u32(16) == 1 else {
      throw missing
    }
    let position = locator.u64(8)
    let (headerEnd, overflow) = position.addingReportingOverflow(56)
    guard !overflow, headerEnd <= locatorPosition else { throw missing }
    let r = try file.read(at: position, count: 56)
    let recordSize = r.u64(4)
    guard r.u32(0) == 0x0606_4B50, recordSize >= 44, recordSize <= locatorPosition,
      position <= locatorPosition - recordSize
    else { throw missing }
    // The record is 12 bytes of prefix plus `recordSize`; extensible data may follow the fixed part.
    guard position + recordSize + 12 <= locatorPosition else { throw missing }
    return Zip64End(
      position: position, disk: r.u32(16), cdDisk: r.u32(20), entriesOnDisk: r.u64(24),
      total: r.u64(32), cdSize: r.u64(40), cdOffset: r.u64(48))
  }

  // MARK: Central directory

  /// Parses exactly `location.entryCount` entries; the directory must be consumed completely.
  static func readCentralDirectory(
    _ file: FileSource, _ location: CentralDirectoryLocation, limits: ExtractionLimits
  ) throws -> [CentralRecord] {
    let end = location.offset + location.size  // validated by locateCentralDirectory
    var position = location.offset
    var records: [CentralRecord] = []
    while position < end {
      guard end - position >= UInt64(centralHeaderSize) else {
        throw SafeUnzipError.malformed("truncated central directory header")
      }
      let h = try file.read(at: position, count: centralHeaderSize)
      guard h.u32(0) == 0x0201_4B50 else {
        throw SafeUnzipError.malformed("bad central directory signature")
      }
      let nameLength = Int(h.u16(28))
      let extraLength = Int(h.u16(30))
      let variable = nameLength + extraLength + Int(h.u16(32))
      guard UInt64(centralHeaderSize + variable) <= end - position else {
        throw SafeUnzipError.malformed("central directory entry exceeds the directory")
      }
      let v = try file.read(at: position + UInt64(centralHeaderSize), count: variable)
      position += UInt64(centralHeaderSize + variable)
      if records.count >= limits.maxEntries {
        throw SafeUnzipError.tooManyEntries(records.count + 1)
      }
      records.append(
        try centralRecord(
          h, name: Array(v[0..<nameLength]), extra: Array(v[nameLength..<nameLength + extraLength]),
          limits: limits))
    }
    guard UInt64(records.count) == location.entryCount else {
      throw SafeUnzipError.malformed(
        "end record declares \(location.entryCount) entries but the directory holds \(records.count)"
      )
    }
    return records
  }

  private static func centralRecord(
    _ h: [UInt8], name: [UInt8], extra: [UInt8], limits: ExtractionLimits
  ) throws -> CentralRecord {
    let versionMadeBy = h.u16(4)
    let versionNeeded = h.u16(6)
    let flags = h.u16(8)
    let method = h.u16(10)
    var diskStart = UInt32(h.u16(34))
    let externalAttributes = h.u32(38)
    var compressed = UInt64(h.u32(20))
    var uncompressed = UInt64(h.u32(24))
    var localOffset = UInt64(h.u32(42))

    // Not `String(data:encoding:)`, which silently drops a leading BOM; require a byte round trip.
    let rawPath = String(decoding: name, as: UTF8.self)
    guard rawPath.utf8.elementsEqual(name) else {
      throw SafeUnzipError.malformed("entry name is not valid UTF-8")
    }
    // Bits 0 (encrypted), 6 (strong encryption) and 13 (masked headers).
    guard flags & 0x2041 == 0 else {
      throw SafeUnzipError.unsupported("encrypted entry \(rawPath)")
    }
    guard method == 0 || method == 8 else {
      throw SafeUnzipError.unsupported("compression method \(method) of \(rawPath)")
    }
    guard versionNeeded & 0xFF <= 63 else {
      throw SafeUnzipError.unsupported("version \(versionNeeded) needed to extract \(rawPath)")
    }

    var wantsZip64 = h.u32(24) == marker32 || h.u32(20) == marker32 || h.u32(42) == marker32
    wantsZip64 = wantsZip64 || h.u16(34) == marker16
    if wantsZip64 {
      guard let z = try zip64Field(in: extra) else {
        throw SafeUnzipError.malformed("ZIP64 marker without ZIP64 extra field in \(rawPath)")
      }
      var cursor = 0
      func next(_ size: Int) throws -> UInt64 {
        guard cursor + size <= z.count else {
          throw SafeUnzipError.malformed("ZIP64 extra field too short in \(rawPath)")
        }
        defer { cursor += size }
        return size == 8 ? z.u64(cursor) : UInt64(z.u32(cursor))
      }
      if h.u32(24) == marker32 { uncompressed = try next(8) }
      if h.u32(20) == marker32 { compressed = try next(8) }
      if h.u32(42) == marker32 { localOffset = try next(8) }
      if h.u16(34) == marker16 { diskStart = UInt32(truncatingIfNeeded: try next(4)) }
    } else {
      _ = try zip64Field(in: extra)  // still validates the extra-field structure
    }
    guard diskStart == 0 else { throw SafeUnzipError.unsupported("multi-disk archives") }

    let path = try ZipPath.normalize(rawPath, limits: limits)
    let isSymlink = versionMadeBy >> 8 == 3 && (externalAttributes >> 16) & 0o170000 == 0o120000
    let isDirectory = !isSymlink && rawPath.hasSuffix("/")
    if method == 0, compressed != uncompressed {
      throw SafeUnzipError.malformed(
        "stored entry \(path) has different compressed and uncompressed sizes")
    }
    if isDirectory, uncompressed != 0 {
      throw SafeUnzipError.malformed("directory entry \(path) has data")
    }
    return CentralRecord(
      path: path, rawName: name, isDirectory: isDirectory, isSymlink: isSymlink, method: method,
      crc32: h.u32(16), compressedSize: compressed, uncompressedSize: uncompressed,
      localOffset: localOffset)
  }

  /// The payload of the ZIP64 extended-information field (id 1), or nil. Validates that all
  /// extra-field blocks fit inside `extra` and that ZIP64 occurs at most once.
  private static func zip64Field(in extra: [UInt8]) throws -> [UInt8]? {
    var cursor = 0
    var result: [UInt8]?
    while cursor < extra.count {
      guard extra.count - cursor >= 4 else {
        throw SafeUnzipError.malformed("truncated extra field")
      }
      let id = extra.u16(cursor)
      let size = Int(extra.u16(cursor + 2))
      guard extra.count - cursor - 4 >= size else {
        throw SafeUnzipError.malformed("extra field block exceeds the extra data")
      }
      if id == 1 {
        guard result == nil else { throw SafeUnzipError.malformed("duplicate ZIP64 extra field") }
        result = Array(extra[cursor + 4..<cursor + 4 + size])
      }
      cursor += 4 + size
    }
    return result
  }

  // MARK: Local headers

  /// Validates the local header of `record` against the central entry and returns the byte range
  /// `[localOffset, dataEnd)` occupied by the header and its data, which ends before `cdStart`.
  static func validateLocalHeader(_ file: FileSource, _ record: CentralRecord, cdStart: UInt64)
    throws -> Range<UInt64>
  {
    let path = record.path
    let bad = { (why: String) in SafeUnzipError.malformed("\(why) in local header of \(path)") }
    let start = record.localOffset
    guard start <= file.size, file.size - start >= UInt64(localHeaderSize) else {
      throw bad("offset outside the file")
    }
    let h = try file.read(at: start, count: localHeaderSize)
    guard h.u32(0) == 0x0403_4B50 else { throw bad("bad signature") }
    let flags = h.u16(6)
    guard flags & 0x2041 == 0 else { throw SafeUnzipError.unsupported("encrypted entry \(path)") }
    guard h.u16(8) == record.method else { throw bad("compression method mismatch") }
    let nameLength = Int(h.u16(26))
    let extraLength = Int(h.u16(28))
    guard nameLength == record.rawName.count else { throw bad("name mismatch") }
    let nameStart = start + UInt64(localHeaderSize)
    let dataStart = try nameStart.plus(UInt64(nameLength + extraLength), "local header length")
    let dataEnd = try dataStart.plus(record.compressedSize, "entry data range")
    guard dataEnd <= cdStart else { throw bad("data extends into or past the central directory") }
    let variable = try file.read(at: nameStart, count: nameLength + extraLength)
    guard Array(variable[0..<nameLength]) == record.rawName else { throw bad("name mismatch") }

    if flags & 0x8 == 0 {  // sizes and CRC are in the header, not in a data descriptor
      var compressed = UInt64(h.u32(18))
      var uncompressed = UInt64(h.u32(22))
      if h.u32(18) == marker32 || h.u32(22) == marker32 {
        guard let z = try zip64Field(in: Array(variable[nameLength...])), z.count >= 16 else {
          throw bad("ZIP64 marker without ZIP64 extra field")
        }
        if h.u32(22) == marker32 { uncompressed = z.u64(0) }
        if h.u32(18) == marker32 { compressed = z.u64(8) }
      }
      guard h.u32(14) == record.crc32, compressed == record.compressedSize,
        uncompressed == record.uncompressedSize
      else { throw bad("CRC or size mismatch with the central directory") }
    }
    return start..<dataEnd
  }

  /// Throws if any two ranges overlap.
  static func rejectOverlaps(_ ranges: [Range<UInt64>]) throws {
    let sorted = ranges.sorted { $0.lowerBound < $1.lowerBound }
    for (a, b) in zip(sorted, sorted.dropFirst()) where b.lowerBound < a.upperBound {
      throw SafeUnzipError.malformed("overlapping entry data")
    }
  }
}
