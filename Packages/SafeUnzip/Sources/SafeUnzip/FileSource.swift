import Foundation

#if canImport(Glibc)
  import Glibc
#elseif canImport(Musl)
  import Musl
#endif

/// A read-only regular file read with explicit offsets (`pread`), so reads are independent and
/// thread-safe, and a file modified after opening can only change bytes, never fault.
final class FileSource: Sendable {
  let fd: Int32
  let size: UInt64

  init(url: URL) throws {
    let fd = open(url.path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
    guard fd >= 0 else {
      throw SafeUnzipError.openFailed(
        "cannot open \(url.path): \(String(cString: strerror(errno)))")
    }
    var st = stat()
    guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size >= 0 else {
      close(fd)
      throw SafeUnzipError.openFailed("\(url.path) is not a regular file")
    }
    self.fd = fd
    self.size = UInt64(st.st_size)
  }

  deinit { close(fd) }

  /// Fills `buffer` with `count` bytes at `offset`; the range must lie inside the file.
  func read(at offset: UInt64, into buffer: UnsafeMutableRawPointer, count: Int) throws {
    let (end, overflow) = offset.addingReportingOverflow(UInt64(count))
    guard count >= 0, !overflow, end <= size, let start = Int64(exactly: offset) else {
      throw SafeUnzipError.malformed("read outside of the file (offset \(offset), \(count) bytes)")
    }
    var done = 0
    while done < count {
      let n = pread(fd, buffer + done, count - done, off_t(start) + off_t(done))
      if n < 0 {
        if errno == EINTR { continue }
        throw SafeUnzipError.ioError("read failed: \(String(cString: strerror(errno)))")
      }
      if n == 0 { throw SafeUnzipError.malformed("archive file shrank while reading") }
      done += n
    }
  }

  func read(at offset: UInt64, count: Int) throws -> [UInt8] {
    var bytes = [UInt8](repeating: 0, count: count)
    try bytes.withUnsafeMutableBytes { raw in
      if count > 0 { try read(at: offset, into: raw.baseAddress!, count: count) }
    }
    return bytes
  }
}

extension [UInt8] {
  // Callers check lengths first; these helpers only decode.
  func u16(_ o: Int) -> UInt16 { UInt16(self[o]) | UInt16(self[o + 1]) << 8 }
  func u32(_ o: Int) -> UInt32 { UInt32(u16(o)) | UInt32(u16(o + 2)) << 16 }
  func u64(_ o: Int) -> UInt64 { UInt64(u32(o)) | UInt64(u32(o + 4)) << 32 }
}

extension UInt64 {
  /// Overflow-checked addition that reports archive corruption instead of trapping.
  func plus(_ other: UInt64, _ what: @autoclosure () -> String) throws -> UInt64 {
    let (sum, overflow) = addingReportingOverflow(other)
    if overflow { throw SafeUnzipError.malformed("\(what()) overflows") }
    return sum
  }
}
