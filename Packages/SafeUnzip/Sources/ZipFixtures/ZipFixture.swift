import CZlib
import Foundation

/// Builds ZIP archives for tests, including malicious ones that real tools refuse to write.
///
/// The writer is hand-rolled (stored and raw-deflate entries via zlib) and can produce ZIP64
/// records, data descriptors, arbitrary local/central mismatches, custom end-record counts,
/// overlapping data offsets, unterminated deflate streams and symlink attributes.
///
/// TEST SUPPORT ONLY: the `ZipFixtures` product is not covered by semantic-versioning guarantees
/// and must not be linked into shipping binaries.
public enum ZipFixture {
  public enum Method: UInt16, Sendable {
    case stored = 0
    case deflated = 8
  }

  public struct Entry {
    public var path: String
    public var data: Data
    public var isSymlink: Bool
    /// Written into the local AND central header instead of the real size (simulates a lie).
    public var declaredUncompressedSize: UInt32?
    public var method: Method
    /// Replaces the compressed bytes (for example an unterminated deflate stream).
    public var rawCompressed: Data?
    /// Sizes and CRC go into a trailing data descriptor (bit 3); local fields are zero.
    public var useDataDescriptor: Bool
    /// CRC written to the central directory (and local header unless a descriptor is used).
    public var crc: UInt32?
    /// CRC written to the local header only / to the data descriptor only.
    public var localCRC: UInt32?
    public var descriptorCRC: UInt32?
    /// Writes 0xFFFFFFFF markers plus ZIP64 extra fields (central and, without a descriptor,
    /// local) instead of the 32-bit values.
    public var zip64: Bool
    /// Name / method in the local header when they should differ from the central ones.
    public var localPath: String?
    public var localMethod: UInt16?
    /// Local header offset written to the central directory (forces ZIP64 when above 32 bits).
    public var centralLocalOffset: UInt64?
    /// Compressed size written to both headers instead of the real one.
    public var declaredCompressedSize: UInt64?
    /// Sets general-purpose bit 0 (encryption).
    public var encrypted: Bool
    /// Compression-method field written to the central directory only.
    public var centralMethod: UInt16?

    public init(
      path: String, data: Data = Data(), isSymlink: Bool = false,
      declaredUncompressedSize: UInt32? = nil, method: Method = .stored,
      rawCompressed: Data? = nil, useDataDescriptor: Bool = false, crc: UInt32? = nil,
      localCRC: UInt32? = nil, descriptorCRC: UInt32? = nil, zip64: Bool = false,
      localPath: String? = nil, localMethod: UInt16? = nil, centralLocalOffset: UInt64? = nil,
      declaredCompressedSize: UInt64? = nil, encrypted: Bool = false, centralMethod: UInt16? = nil
    ) {
      self.path = path
      self.data = data
      self.isSymlink = isSymlink
      self.declaredUncompressedSize = declaredUncompressedSize
      self.method = method
      self.rawCompressed = rawCompressed
      self.useDataDescriptor = useDataDescriptor
      self.crc = crc
      self.localCRC = localCRC
      self.descriptorCRC = descriptorCRC
      self.zip64 = zip64
      self.localPath = localPath
      self.localMethod = localMethod
      self.centralLocalOffset = centralLocalOffset
      self.declaredCompressedSize = declaredCompressedSize
      self.encrypted = encrypted
      self.centralMethod = centralMethod
    }
  }

  /// Archive-level knobs for the end records.
  public struct Options {
    /// Writes a ZIP64 end record and locator, and 0xFFFF/0xFFFFFFFF markers in the end record.
    public var zip64End = false
    /// 16-bit entry count written to the end record (both fields) instead of the real count.
    public var endEntryCount: UInt16?
    /// Entry count written to the ZIP64 end record instead of the real count.
    public var zip64EntryCount: UInt64?
    /// Central directory offset written to the ZIP64 end record instead of the real one.
    public var zip64DirectoryOffset: UInt64?
    /// Disk number written to the end record.
    public var diskNumber: UInt16 = 0
    public var comment = Data()
    /// Bytes appended to the central directory before the end record is written.
    public var trailingDirectoryBytes = Data()

    public init() {}
  }

  // MARK: CRC and deflate

  public static func crc32(_ data: Data) -> UInt32 {
    var c: UInt32 = 0xFFFF_FFFF
    for byte in data {
      c = table[Int((c ^ UInt32(byte)) & 0xFF)] ^ (c >> 8)
    }
    return ~c
  }

  private static let table: [UInt32] = (0..<256).map { n in
    var c = UInt32(n)
    for _ in 0..<8 { c = c & 1 == 1 ? 0xEDB8_8320 ^ (c >> 1) : c >> 1 }
    return c
  }

  /// Raw DEFLATE (no zlib header). With `finish: false` the stream ends at a sync-flush point
  /// without a final block, i.e. it is unterminated.
  public static func rawDeflate(_ data: Data, finish: Bool = true) -> Data {
    // zlib checks the init-time address on every call: keep the stream at one heap address.
    let z = UnsafeMutablePointer<z_stream>.allocate(capacity: 1)
    z.initialize(to: z_stream())
    defer {
      z.deinitialize(count: 1)
      z.deallocate()
    }
    let ok = deflateInit2_(
      z, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY, ZLIB_VERSION,
      Int32(MemoryLayout<z_stream>.size))
    precondition(ok == Z_OK, "deflateInit2 failed")
    defer { deflateEnd(z) }
    var input = [UInt8](data)
    var out = [UInt8](repeating: 0, count: Int(deflateBound(z, uLong(input.count))) + 64)
    let outCount = out.count
    var produced = 0
    input.withUnsafeMutableBufferPointer { inBuf in
      out.withUnsafeMutableBufferPointer { outBuf in
        z.pointee.next_in = inBuf.baseAddress
        z.pointee.avail_in = uInt(inBuf.count)
        z.pointee.next_out = outBuf.baseAddress
        z.pointee.avail_out = uInt(outCount)
        let status = deflate(z, finish ? Z_FINISH : Z_SYNC_FLUSH)
        precondition(status == Z_STREAM_END || (!finish && status == Z_OK), "deflate failed")
        produced = outCount - Int(z.pointee.avail_out)
      }
    }
    return Data(out.prefix(produced))
  }

  // MARK: Writers

  /// Method 0 (stored) archive; paths are written verbatim (UTF-8 flag set).
  public static func storedZip(_ entries: [Entry]) -> Data {
    zip(
      entries.map {
        var e = $0
        e.method = .stored
        return e
      })
  }

  /// Deflate-compressed archive.
  public static func deflatedZip(_ entries: [(path: String, data: Data)]) throws -> Data {
    zip(entries.map { Entry(path: $0.path, data: $0.data, method: .deflated) })
  }

  /// Writes `entries` as given, honouring each entry's method and overrides.
  public static func zip(_ entries: [Entry], options: Options = Options()) -> Data {
    var out = Data()
    var central = Data()
    for e in entries {
      let name = Data(e.path.utf8)
      let localName = Data((e.localPath ?? e.path).utf8)
      let compressed: Data =
        e.rawCompressed ?? (e.method == .deflated ? rawDeflate(e.data) : e.data)
      let realCRC = crc32(e.data)
      let crc = e.crc ?? realCRC
      let csize = e.declaredCompressedSize ?? UInt64(compressed.count)
      let usize = UInt64(e.declaredUncompressedSize ?? UInt32(truncatingIfNeeded: e.data.count))
      let offset = UInt64(out.count)
      let isDir = e.path.hasSuffix("/")
      let mode: UInt32 = e.isSymlink ? 0o120777 : (isDir ? 0o040755 : 0o100644)
      var flags: UInt16 = 0x0800
      if e.useDataDescriptor { flags |= 0x8 }
      if e.encrypted { flags |= 0x1 }

      // Local header
      var localExtra = Data()
      var lcsize = UInt32(truncatingIfNeeded: csize)
      var lusize = UInt32(truncatingIfNeeded: usize)
      if e.zip64 && !e.useDataDescriptor {
        lcsize = 0xFFFF_FFFF
        lusize = 0xFFFF_FFFF
        localExtra.le16(1)
        localExtra.le16(16)
        localExtra.le64(usize)
        localExtra.le64(csize)
      }
      out.le32(0x0403_4B50)
      out.le16(e.zip64 ? 45 : 20)
      out.le16(flags)
      out.le16(e.localMethod ?? e.method.rawValue)
      out.le16(0)
      out.le16(0x21)  // 1980-01-01
      out.le32(e.useDataDescriptor ? 0 : (e.localCRC ?? crc))
      out.le32(e.useDataDescriptor ? 0 : lcsize)
      out.le32(e.useDataDescriptor ? 0 : lusize)
      out.le16(UInt16(localName.count))
      out.le16(UInt16(localExtra.count))
      out.append(localName)
      out.append(localExtra)
      out.append(compressed)
      if e.useDataDescriptor {
        out.le32(0x0807_4B50)
        out.le32(e.descriptorCRC ?? crc)
        if e.zip64 {
          out.le64(csize)
          out.le64(usize)
        } else {
          out.le32(UInt32(truncatingIfNeeded: csize))
          out.le32(UInt32(truncatingIfNeeded: usize))
        }
      }

      // Central header
      let centralOffset = e.centralLocalOffset ?? offset
      var extra = Data()
      var ccsize = UInt32(truncatingIfNeeded: csize)
      var cusize = UInt32(truncatingIfNeeded: usize)
      var coffset = UInt32(truncatingIfNeeded: centralOffset)
      var fields = Data()
      if e.zip64 {
        cusize = 0xFFFF_FFFF
        ccsize = 0xFFFF_FFFF
        fields.le64(usize)
        fields.le64(csize)
      }
      if e.zip64 || centralOffset > 0xFFFF_FFFF {
        coffset = 0xFFFF_FFFF
        fields.le64(centralOffset)
      }
      if !fields.isEmpty {
        extra.le16(1)
        extra.le16(UInt16(fields.count))
        extra.append(fields)
      }
      central.le32(0x0201_4B50)
      central.le16(3 << 8 | (extra.isEmpty ? 20 : 45))
      central.le16(extra.isEmpty ? 20 : 45)
      central.le16(flags)
      central.le16(e.centralMethod ?? e.method.rawValue)
      central.le16(0)
      central.le16(0x21)
      central.le32(crc)
      central.le32(ccsize)
      central.le32(cusize)
      central.le16(UInt16(name.count))
      central.le16(UInt16(extra.count))
      central.le16(0)
      central.le16(0)
      central.le16(0)
      central.le32(mode << 16)
      central.le32(coffset)
      central.append(name)
      central.append(extra)
    }
    central.append(options.trailingDirectoryBytes)

    let directoryOffset = UInt64(out.count)
    out.append(central)
    let count = UInt64(entries.count)
    if options.zip64End {
      let recordOffset = UInt64(out.count)
      out.le32(0x0606_4B50)
      out.le64(44)
      out.le16(45)
      out.le16(45)
      out.le32(0)
      out.le32(0)
      out.le64(options.zip64EntryCount ?? count)
      out.le64(options.zip64EntryCount ?? count)
      out.le64(UInt64(central.count))
      out.le64(options.zip64DirectoryOffset ?? directoryOffset)
      out.le32(0x0706_4B50)
      out.le32(0)
      out.le64(recordOffset)
      out.le32(1)
    }
    out.le32(0x0605_4B50)
    out.le16(options.diskNumber)
    out.le16(0)
    let shortCount = options.zip64End ? 0xFFFF : (options.endEntryCount ?? UInt16(count))
    out.le16(shortCount)
    out.le16(shortCount)
    out.le32(options.zip64End ? 0xFFFF_FFFF : UInt32(central.count))
    out.le32(options.zip64End ? 0xFFFF_FFFF : UInt32(directoryOffset))
    out.le16(UInt16(options.comment.count))
    out.append(options.comment)
    return out
  }
}

extension Data {
  fileprivate mutating func le16(_ v: UInt16) {
    append(contentsOf: [UInt8(v & 0xFF), UInt8(v >> 8)])
  }
  fileprivate mutating func le32(_ v: UInt32) {
    le16(UInt16(v & 0xFFFF))
    le16(UInt16(v >> 16))
  }
  fileprivate mutating func le64(_ v: UInt64) {
    le32(UInt32(v & 0xFFFF_FFFF))
    le32(UInt32(v >> 32))
  }
}
