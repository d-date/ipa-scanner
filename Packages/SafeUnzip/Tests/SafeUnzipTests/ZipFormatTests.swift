import Foundation
import Testing
import ZipFixtures

@testable import SafeUnzip

private func write(_ data: Data) -> URL {
  let dir = FileManager.default.temporaryDirectory.appendingPathComponent(
    "safeunzip-\(UUID().uuidString)")
  try! FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
  let url = dir.appendingPathComponent("t.zip")
  try! data.write(to: url)
  return url
}

private func isMalformed(_ error: any Error) -> Bool {
  if case SafeUnzipError.malformed = error { return true }
  return false
}

private func isOpenFailed(_ error: any Error) -> Bool {
  if case SafeUnzipError.openFailed = error { return true }
  return false
}

private func isUnsupported(_ error: any Error) -> Bool {
  if case SafeUnzipError.unsupported = error { return true }
  return false
}

private func expectThrows(
  _ matches: (any Error) -> Bool, sourceLocation: SourceLocation = #_sourceLocation,
  _ body: () throws -> some Any
) {
  do {
    _ = try body()
    Issue.record("expected an error", sourceLocation: sourceLocation)
  } catch {
    #expect(matches(error), "unexpected error \(error)", sourceLocation: sourceLocation)
  }
}

/// Compressible but not trivially so (ratio stays far below the default limit).
private func sampleData(_ count: Int) -> Data {
  var state: UInt32 = 12345
  return Data(
    (0..<count).map { _ in
      state = state &* 1_664_525 &+ 1_013_904_223
      return UInt8(truncatingIfNeeded: state >> 24) & 0x0F
    })
}

@Suite struct ZipFormatTests {
  // MARK: Round trips

  @Test(arguments: [false, true])
  func storedAndDeflatedRoundTrip(zip64: Bool) throws {
    let big = sampleData(300_000)
    let zip = ZipFixture.zip(
      [
        .init(path: "dir/", data: Data()),
        .init(path: "dir/stored.bin", data: big, zip64: zip64),
        .init(path: "dir/deflated.bin", data: big, method: .deflated, zip64: zip64),
        .init(
          path: "dir/descriptor.bin", data: big, method: .deflated, useDataDescriptor: true,
          zip64: zip64),
        .init(path: "empty", data: Data()),
        .init(path: "emptyDeflated", data: Data(), method: .deflated),
      ],
      options: {
        var o = ZipFixture.Options()
        o.zip64End = zip64
        return o
      }())
    let a = try SafeArchive(url: write(zip))
    #expect(a.entries.count == 6)
    for path in ["dir/stored.bin", "dir/deflated.bin", "dir/descriptor.bin"] {
      #expect(try a.read(path) == big)
    }
    #expect(try a.read("empty").isEmpty)
    #expect(try a.read("emptyDeflated").isEmpty)
    let dest = write(Data()).deletingLastPathComponent().appendingPathComponent("out")
    try a.extract(to: dest)
    #expect(try Data(contentsOf: dest.appendingPathComponent("dir/deflated.bin")) == big)
  }

  @Test func endRecordCommentAndFakeSignatureInsideIt() throws {
    var options = ZipFixture.Options()
    options.comment = Data("PK\u{5}\u{6} not a record".utf8)
    let zip = ZipFixture.zip([.init(path: "a", data: Data("1".utf8))], options: options)
    #expect(try SafeArchive(url: write(zip)).entries.count == 1)
  }

  // MARK: Review findings

  // 1: unvalidated ZIP64 offsets must be rejected, not converted to off_t.
  @Test(arguments: [UInt64(1) << 63, UInt64.max, UInt64(1) << 40])
  func hugeZip64LocalOffsetIsRejected(offset: UInt64) {
    let zip = ZipFixture.zip([
      .init(path: "a", data: Data("x".utf8), centralLocalOffset: offset)
    ])
    #expect(throws: SafeUnzipError.self) { try SafeArchive(url: write(zip)) }
  }

  @Test(arguments: [UInt64(1) << 63, UInt64.max, UInt64.max - 10])
  func hugeZip64DirectoryOffsetIsRejected(offset: UInt64) {
    var options = ZipFixture.Options()
    options.zip64End = true
    options.zip64DirectoryOffset = offset
    let zip = ZipFixture.zip([.init(path: "a", data: Data("x".utf8))], options: options)
    #expect(throws: SafeUnzipError.self) { try SafeArchive(url: write(zip)) }
  }

  // 2: an unterminated deflate stream must fail promptly instead of looping.
  @Test(.timeLimit(.minutes(1)))
  func unterminatedDeflateStreamIsRejected() throws {
    let data = sampleData(100_000)
    let zip = ZipFixture.zip([
      .init(
        path: "a.bin", data: data, method: .deflated,
        rawCompressed: ZipFixture.rawDeflate(data, finish: false))
    ])
    let a = try SafeArchive(url: write(zip))
    expectThrows(isMalformed) { try a.read("a.bin") }
    #expect(throws: SafeUnzipError.self) { try a.extract(to: write(Data()).appending(path: "out")) }
  }

  @Test(.timeLimit(.minutes(1)))
  func truncatedAndOverlongDeflateStreamsAreRejected() throws {
    let data = sampleData(50_000)
    let full = ZipFixture.rawDeflate(data)
    for compressed in [full.prefix(full.count / 2), full + Data([0, 0, 0, 0])] {
      let zip = ZipFixture.zip([
        .init(path: "a.bin", data: data, method: .deflated, rawCompressed: Data(compressed))
      ])
      let a = try SafeArchive(url: write(zip))
      expectThrows(isMalformed) { try a.read("a.bin") }
    }
  }

  // 6: overlapping ranges are rejected, so compressed bytes cannot be counted for several entries.
  @Test func entryHeaderForgedInsideAnotherEntrysDataOverlaps() {
    let inner = ZipFixture.zip([.init(path: "b", data: Data("XYZ".utf8))])
    let forged = Data(inner.prefix(30 + 1 + 3))
    let zip = ZipFixture.zip([
      .init(path: "a", data: forged),
      .init(path: "b", data: Data("XYZ".utf8), centralLocalOffset: 30 + 1),
    ])
    expectThrows(isMalformed) { try SafeArchive(url: write(zip)) }
  }

  @Test func manyEntriesPointingAtOneDeflateRunAreRejected() {
    let run = Data(repeating: 0, count: 4 << 20)
    let packed = ZipFixture.rawDeflate(run)
    let runCRC = ZipFixture.crc32(run)
    var entries: [ZipFixture.Entry] = [
      .init(path: "e0", data: run, method: .deflated, rawCompressed: packed)
    ]
    entries += (1..<1024).map {
      .init(
        path: "e\($0)", data: Data(), declaredUncompressedSize: UInt32(run.count),
        method: .deflated,
        rawCompressed: Data(),
        crc: runCRC, centralLocalOffset: 0, declaredCompressedSize: UInt64(packed.count))
    }
    let limits = ExtractionLimits(maxCompressionRatio: 10_000_000)
    expectThrows(isMalformed) {
      try SafeArchive(url: write(ZipFixture.zip(entries)), limits: limits)
    }
  }

  // 8: the CRC is the central directory's, never the data descriptor's.
  @Test func centralCRCWinsOverDataDescriptor() throws {
    let data = Data("hello".utf8)
    let real = ZipFixture.crc32(data)
    let lyingCentral = ZipFixture.zip([
      .init(path: "a", data: data, useDataDescriptor: true, crc: real ^ 1, descriptorCRC: real)
    ])
    let a = try SafeArchive(url: write(lyingCentral))
    #expect(throws: SafeUnzipError.crcMismatch("a")) { try a.read("a") }
    let lyingDescriptor = ZipFixture.zip([
      .init(path: "a", data: data, useDataDescriptor: true, descriptorCRC: real ^ 1)
    ])
    #expect(try SafeArchive(url: write(lyingDescriptor)).read("a") == data)
  }

  @Test func localAndCentralHeadersMustAgree() {
    let data = Data("hello".utf8)
    let cases: [ZipFixture.Entry] = [
      .init(path: "a", data: data, localPath: "b"),
      .init(path: "abc", data: data, localPath: "abd"),
      .init(path: "a", data: data, localMethod: 8),
      .init(path: "a", data: data, method: .deflated, localMethod: 0),
      .init(path: "a", data: data, localCRC: 5),
      .init(path: "a", data: data, declaredCompressedSize: 4),
    ]
    for entry in cases {
      expectThrows(isMalformed) { try SafeArchive(url: write(ZipFixture.zip([entry]))) }
    }
  }

  // 9: a 0xFFFF count without a ZIP64 record cannot hide a truncated listing.
  @Test func endCountMarkerWithoutZip64RecordIsRejected() {
    var options = ZipFixture.Options()
    options.endEntryCount = 0xFFFF
    let zip = ZipFixture.zip([.init(path: "a", data: Data("x".utf8))], options: options)
    expectThrows(isOpenFailed) { try SafeArchive(url: write(zip)) }
  }

  @Test(arguments: [0, 2, 5] as [UInt16])
  func wrongEntryCountIsRejected(count: UInt16) {
    var options = ZipFixture.Options()
    options.endEntryCount = count
    let zip = ZipFixture.zip([.init(path: "a", data: Data("x".utf8))], options: options)
    expectThrows(isMalformed) { try SafeArchive(url: write(zip)) }
  }

  @Test func wrongZip64EntryCountIsRejected() {
    var options = ZipFixture.Options()
    options.zip64End = true
    options.zip64EntryCount = 2
    let zip = ZipFixture.zip([.init(path: "a", data: Data("x".utf8))], options: options)
    expectThrows(isMalformed) { try SafeArchive(url: write(zip)) }
  }

  @Test func zip64PathChecksTheOrdinaryDiskFields() {
    var options = ZipFixture.Options()
    options.zip64End = true
    options.diskNumber = 1  // not a marker, and the ZIP64 record says 0
    let zip = ZipFixture.zip([.init(path: "a", data: Data("x".utf8))], options: options)
    expectThrows(isUnsupported) { try SafeArchive(url: write(zip)) }
  }

  // MARK: Unsupported features

  @Test func rejectsEncryptedUnknownMethodAndMultiDisk() {
    let data = Data("x".utf8)
    expectThrows(isUnsupported) {
      try SafeArchive(url: write(ZipFixture.zip([.init(path: "a", data: data, encrypted: true)])))
    }
    expectThrows(isUnsupported) {
      try SafeArchive(url: write(ZipFixture.zip([.init(path: "a", data: data, centralMethod: 99)])))
    }
    var options = ZipFixture.Options()
    options.diskNumber = 1
    expectThrows(isUnsupported) {
      try SafeArchive(url: write(ZipFixture.zip([.init(path: "a", data: data)], options: options)))
    }
  }

  @Test func rejectsTrailingBytesInCentralDirectory() {
    var options = ZipFixture.Options()
    options.trailingDirectoryBytes = Data([1, 2, 3])
    let zip = ZipFixture.zip([.init(path: "a", data: Data("x".utf8))], options: options)
    #expect(throws: SafeUnzipError.self) { try SafeArchive(url: write(zip)) }
  }

  // MARK: Real-world archives

  private func makeTree() throws -> (root: URL, files: [String: Data]) {
    let root = write(Data()).deletingLastPathComponent().appendingPathComponent("tree")
    let fm = FileManager.default
    try fm.createDirectory(
      at: root.appendingPathComponent("sub/deeper"), withIntermediateDirectories: true)
    try fm.createDirectory(
      at: root.appendingPathComponent("emptydir"), withIntermediateDirectories: true)
    let files: [String: Data] = [
      "a.txt": Data("hello\n".utf8),
      "sub/big.bin": sampleData(500_000),
      "sub/deeper/zero.bin": Data(count: 100_000),
      "sub/empty": Data(),
      "sub/日本語 name.txt": Data("unicode".utf8),
    ]
    for (path, data) in files { try data.write(to: root.appendingPathComponent(path)) }
    return (root, files)
  }

  private func run(_ tool: String, _ arguments: [String], in directory: URL) throws -> Bool {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: tool)
    process.arguments = arguments
    process.currentDirectoryURL = directory
    process.standardOutput = FileHandle.nullDevice
    process.standardError = FileHandle.nullDevice
    try process.run()
    process.waitUntilExit()
    return process.terminationStatus == 0
  }

  private func verify(zip: URL, files: [String: Data]) throws {
    let a = try SafeArchive(url: zip)
    for (path, data) in files { #expect(try a.read(path) == data, "\(path)") }
    #expect(a.entry(at: "emptydir")?.kind == .directory)
    #expect(a.skippedSymlinks.isEmpty)
    let dest = zip.deletingLastPathComponent().appendingPathComponent("extracted")
    try a.extract(to: dest)
    for (path, data) in files {
      #expect(try Data(contentsOf: dest.appendingPathComponent(path)) == data)
    }
  }

  @Test(arguments: [[], ["-0"], ["-fz"]] as [[String]])
  func readsArchivesFromInfoZip(flags: [String]) throws {
    guard FileManager.default.isExecutableFile(atPath: "/usr/bin/zip") else { return }
    let (root, files) = try makeTree()
    let out = root.deletingLastPathComponent().appendingPathComponent("zip.zip")
    guard try run("/usr/bin/zip", ["-qr"] + flags + [out.path, "."], in: root) else { return }
    try verify(zip: out, files: files)
  }

  #if os(macOS)
    @Test func readsArchivesFromDitto() throws {
      let (root, files) = try makeTree()
      let out = root.deletingLastPathComponent().appendingPathComponent("ditto.zip")
      let ok = try run("/usr/bin/ditto", ["-c", "-k", "--norsrc", root.path, out.path], in: root)
      #expect(ok)
      try verify(zip: out, files: files)
    }
  #endif
}
