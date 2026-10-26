import CZlib
import Foundation

private let chunkSize = 64 * 1024

/// Streams one entry out of its validated byte range, enforcing every size bound on ACTUAL output.
enum Decompressor {
  /// Calls `sink` with each output chunk. Throws unless the data ends exactly at the declared
  /// size, the deflate stream (if any) is terminated, and the CRC-32 equals the central one.
  static func stream(
    _ file: FileSource, _ record: CentralRecord, dataStart: UInt64, cap: UInt64,
    sink: (UnsafeRawBufferPointer) throws -> Void
  ) throws {
    let path = record.path
    let declared = record.uncompressedSize
    let input = UnsafeMutablePointer<UInt8>.allocate(capacity: chunkSize)
    let output = UnsafeMutablePointer<UInt8>.allocate(capacity: chunkSize)
    defer {
      input.deallocate()
      output.deallocate()
    }
    var crc = crc32(0, nil, 0)
    var produced: UInt64 = 0
    var remaining = record.compressedSize
    var offset = dataStart

    func emit(_ count: Int) throws {
      produced += UInt64(count)
      if produced > declared { throw SafeUnzipError.sizeMismatch(path) }
      if produced > cap { throw SafeUnzipError.entryTooLarge(path, produced) }
      crc = crc32(crc, output, UInt32(count))
      try sink(UnsafeRawBufferPointer(start: output, count: count))
    }

    if record.method == 0 {
      while remaining > 0 {
        let n = Int(min(remaining, UInt64(chunkSize)))
        try file.read(at: offset, into: output, count: n)
        offset += UInt64(n)
        remaining -= UInt64(n)
        try emit(n)
      }
    } else {
      // zlib remembers the address passed to init and checks it on every call, so the stream
      // needs one stable heap address for its whole life.
      let z = UnsafeMutablePointer<z_stream>.allocate(capacity: 1)
      z.initialize(to: z_stream())
      defer {
        z.deinitialize(count: 1)
        z.deallocate()
      }
      guard
        inflateInit2_(z, -MAX_WBITS, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK
      else { throw SafeUnzipError.ioError("zlib initialisation failed") }
      defer { inflateEnd(z) }
      while true {
        if z.pointee.avail_in == 0 && remaining > 0 {
          let n = Int(min(remaining, UInt64(chunkSize)))
          try file.read(at: offset, into: input, count: n)
          offset += UInt64(n)
          remaining -= UInt64(n)
          z.pointee.next_in = input
          z.pointee.avail_in = UInt32(n)
        }
        let availableBefore = z.pointee.avail_in
        z.pointee.next_out = output
        z.pointee.avail_out = UInt32(chunkSize)
        let status = inflate(z, Z_NO_FLUSH)
        guard status == Z_OK || status == Z_STREAM_END || status == Z_BUF_ERROR else {
          throw SafeUnzipError.malformed("corrupt deflate stream in \(path)")
        }
        let have = chunkSize - Int(z.pointee.avail_out)
        if have > 0 { try emit(have) }
        if status == Z_STREAM_END {
          guard z.pointee.avail_in == 0, remaining == 0 else {
            throw SafeUnzipError.malformed("data after the end of the deflate stream in \(path)")
          }
          break
        }
        // Every round must consume input or produce output; this bounds the loop.
        if have == 0 && z.pointee.avail_in == availableBefore {
          throw SafeUnzipError.malformed("unterminated or truncated deflate stream in \(path)")
        }
      }
    }
    guard produced == declared else { throw SafeUnzipError.sizeMismatch(path) }
    guard UInt32(truncatingIfNeeded: crc) == record.crc32 else {
      throw SafeUnzipError.crcMismatch(path)
    }
  }
}
