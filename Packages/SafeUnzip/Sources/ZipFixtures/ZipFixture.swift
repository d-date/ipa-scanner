import Foundation
import ZIPFoundation

/// Builds ZIP archives for tests, including malicious ones that real tools refuse to write.
public enum ZipFixture {
  public struct Entry {
    public var path: String
    public var data: Data
    public var isSymlink: Bool
    /// Written into the headers instead of the real size, to simulate a lying archive.
    public var declaredUncompressedSize: UInt32?

    public init(
      path: String, data: Data = Data(), isSymlink: Bool = false,
      declaredUncompressedSize: UInt32? = nil
    ) {
      self.path = path
      self.data = data
      self.isSymlink = isSymlink
      self.declaredUncompressedSize = declaredUncompressedSize
    }
  }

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

  /// Method 0 (stored) archive; paths are written verbatim (UTF-8 flag set).
  public static func storedZip(_ entries: [Entry]) -> Data {
    var out = Data()
    var central = Data()
    for e in entries {
      let name = Data(e.path.utf8)
      let crc = crc32(e.data)
      let size = UInt32(e.data.count)
      let usize = e.declaredUncompressedSize ?? size
      let offset = UInt32(out.count)
      let isDir = e.path.hasSuffix("/")
      let mode: UInt32 = e.isSymlink ? 0o120777 : (isDir ? 0o040755 : 0o100644)

      out.le32(0x0403_4B50)
      out.le16(20)
      out.le16(0x0800)
      out.le16(0)
      out.le16(0)
      out.le16(0x21)  // 1980-01-01
      out.le32(crc)
      out.le32(size)
      out.le32(usize)
      out.le16(UInt16(name.count))
      out.le16(0)
      out.append(name)
      out.append(e.data)

      central.le32(0x0201_4B50)
      central.le16(3 << 8 | 20)
      central.le16(20)
      central.le16(0x0800)
      central.le16(0)
      central.le16(0)
      central.le16(0x21)
      central.le32(crc)
      central.le32(size)
      central.le32(usize)
      central.le16(UInt16(name.count))
      central.le16(0)
      central.le16(0)
      central.le16(0)
      central.le16(0)
      central.le32(mode << 16)
      central.le32(offset)
      central.append(name)
    }
    let cdOffset = UInt32(out.count)
    out.append(central)
    out.le32(0x0605_4B50)
    out.le16(0)
    out.le16(0)
    out.le16(UInt16(entries.count))
    out.le16(UInt16(entries.count))
    out.le32(UInt32(central.count))
    out.le32(cdOffset)
    out.le16(0)
    return out
  }

  /// Deflate-compressed archive written by ZIPFoundation (via a temp file).
  public static func deflatedZip(_ entries: [(path: String, data: Data)]) throws -> Data {
    let url = FileManager.default.temporaryDirectory.appendingPathComponent(
      "zipfixture-\(UUID().uuidString).zip")
    defer { try? FileManager.default.removeItem(at: url) }
    let archive = try Archive(url: url, accessMode: .create)
    for e in entries {
      try archive.addEntry(
        with: e.path, type: .file, uncompressedSize: Int64(e.data.count),
        compressionMethod: .deflate
      ) { position, size in
        e.data.subdata(in: Int(position)..<Int(position) + size)
      }
    }
    return try Data(contentsOf: url)
  }
}

extension Data {
  fileprivate mutating func le16(_ v: UInt16) {
    append(contentsOf: [UInt8(v & 0xFF), UInt8(v >> 8)])
  }
  fileprivate mutating func le32(_ v: UInt32) {
    append(contentsOf: [
      UInt8(v & 0xFF), UInt8(v >> 8 & 0xFF), UInt8(v >> 16 & 0xFF), UInt8(v >> 24),
    ])
  }
}
