import Foundation

public struct BlobIndex: Sendable, Equatable {
  public let type: UInt32
  public let magic: UInt32
  public let offset: UInt32
}

public struct CodeDirectory: Sendable {
  public let version: UInt32
  public let flags: UInt32
  public let hashType: UInt8
  public let hashSize: UInt8
  public let pageSizeLog2: UInt8
  public let identifier: String
  public let teamIdentifier: String?
  public let codeLimit: UInt64
  public let nSpecialSlots: UInt32
  public let nCodeSlots: UInt32
  public let execSegFlags: UInt64?

  public var hashTypeName: String {
    switch hashType {
    case 1: "sha1"
    case 2: "sha256"
    case 3: "sha256-truncated"
    case 4: "sha384"
    default: "unknown(\(hashType))"
    }
  }

  /// `blob` is a big-endian window covering exactly this CodeDirectory blob.
  init(blob: Reader) throws {
    version = try blob.u32(8)
    flags = try blob.u32(12)
    let identOffset = try blob.u32(20)
    nSpecialSlots = try blob.u32(24)
    nCodeSlots = try blob.u32(28)
    let limit32 = try blob.u32(32)
    hashSize = try blob.u8(36)
    hashType = try blob.u8(37)
    pageSizeLog2 = try blob.u8(39)
    identifier = blob.cString(UInt64(identOffset)) ?? ""
    if version >= 0x20200 {
      let teamOffset = try blob.u32(48)
      teamIdentifier = teamOffset == 0 ? nil : blob.cString(UInt64(teamOffset))
    } else {
      teamIdentifier = nil
    }
    codeLimit = (version >= 0x20300 && limit32 == 0) ? try blob.u64(56) : UInt64(limit32)
    execSegFlags = version >= 0x20400 ? try blob.u64(80) : nil
  }
}

public struct CodeSignature: Sendable {
  public let blobs: [BlobIndex]
  public let codeDirectories: [CodeDirectory]
  public let entitlementsXML: Data?
  public let entitlementsDER: Data?
  public let hasCMSSignature: Bool
  public let cmsSignatureSize: Int
  public let hasRequirements: Bool
  public static let maxBlobs: UInt64 = 64

  /// Everything in the SuperBlob is big-endian regardless of the Mach-O byte order.
  init(superBlob sb: Reader) throws {
    guard try sb.u32(0) == 0xfade_0cc0 else { throw MachOError.malformed("bad SuperBlob magic") }
    let length = UInt64(try sb.u32(4))
    let count = UInt64(try sb.u32(8))
    guard length >= 12, length <= sb.size else {
      throw MachOError.malformed("bad SuperBlob length")
    }
    // Real signatures carry ~10 blobs; the cap bounds work on crafted SuperBlobs.
    guard count <= Self.maxBlobs else {
      throw MachOError.malformed("SuperBlob count \(count) exceeds \(Self.maxBlobs)")
    }
    guard count <= (length - 12) / 8 else {
      throw MachOError.malformed("SuperBlob count \(count) exceeds length")
    }
    let body = try sb.sub(0, length)

    var blobs: [BlobIndex] = []
    var dirs: [CodeDirectory] = []
    var xml: Data?
    var der: Data?
    var cms = 0
    var reqs = false
    for i in 0..<count {
      let type = try body.u32(12 + i * 8)
      let off = UInt64(try body.u32(12 + i * 8 + 4))
      let magic = try body.u32(off)
      let len = UInt64(try body.u32(off + 4))
      guard len >= 8, off + len <= body.size else {
        throw MachOError.malformed("blob \(i) out of range")
      }
      blobs.append(BlobIndex(type: type, magic: magic, offset: UInt32(off)))
      switch (type, magic) {
      case (0, 0xfade_0c02),
        (0x1000...0x1004, 0xfade_0c02) where dirs.count < 6:
        dirs.append(try CodeDirectory(blob: try body.sub(off, len)))
      case (5, 0xfade_7171):
        if xml == nil { xml = try body.bytes(off + 8, len - 8) }
      case (7, 0xfade_7172):
        if der == nil { der = try body.bytes(off + 8, len - 8) }
      case (0x10000, 0xfade_0b01):
        cms = max(cms, Int(len - 8))
      case (2, 0xfade_0c01):
        reqs = true
      default:
        break
      }
    }
    self.blobs = blobs
    codeDirectories = dirs
    entitlementsXML = xml
    entitlementsDER = der
    hasCMSSignature = cms > 0
    cmsSignatureSize = cms
    hasRequirements = reqs
  }
}
