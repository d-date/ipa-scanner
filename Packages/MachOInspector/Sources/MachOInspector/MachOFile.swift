import Foundation

public struct MachOFile: Sendable {
  public let isFat: Bool
  public let slices: [MachOSlice]

  public static let maxFatArchitectures: UInt32 = 64

  public init(data: Data) throws {
    let file = Reader(data: data, bigEndian: true)
    guard file.size >= 4 else { throw MachOError.truncated("file shorter than magic") }
    let magic = try file.u32(0)
    guard magic == 0xcafe_babe || magic == 0xcafe_babf else {
      isFat = false
      slices = [try MachOSlice(file: file, fileOffset: 0, size: file.size)]
      return
    }
    let is64 = magic == 0xcafe_babf
    let count = try file.u32(4)
    guard count > 0, count <= Self.maxFatArchitectures else {
      throw MachOError.malformed("invalid fat arch count \(count)")
    }
    let entrySize: UInt64 = is64 ? 32 : 20
    var result: [MachOSlice] = []
    var ranges: [Range<UInt64>] = []
    for i in 0..<UInt64(count) {
      let e = 8 + i * entrySize
      let offset = is64 ? try file.u64(e + 8) : UInt64(try file.u32(e + 8))
      let size = is64 ? try file.u64(e + 16) : UInt64(try file.u32(e + 12))
      guard offset <= file.size, size <= file.size - offset else {
        throw MachOError.truncated("fat slice \(i) exceeds file")
      }
      // Overlapping slices would let one region be parsed up to 64 times.
      guard !ranges.contains(where: { $0.overlaps(offset..<offset + size) }) else {
        throw MachOError.malformed("fat slice \(i) overlaps another slice")
      }
      ranges.append(offset..<offset + size)
      result.append(try MachOSlice(file: file, fileOffset: offset, size: size))
    }
    isFat = true
    slices = result
  }

  public static func isMachO(_ data: Data) -> Bool {
    guard data.count >= 4 else { return false }
    let s = data.startIndex
    let m =
      (UInt32(data[s]) << 24) | (UInt32(data[s + 1]) << 16) | (UInt32(data[s + 2]) << 8)
      | UInt32(data[s + 3])
    return [0xfeed_face, 0xfeed_facf, 0xcefa_edfe, 0xcffa_edfe, 0xcafe_babe, 0xcafe_babf].contains(
      m)
  }
}
