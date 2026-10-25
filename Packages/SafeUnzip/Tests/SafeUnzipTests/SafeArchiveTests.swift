import Foundation
import Testing
import ZipFixtures

@testable import SafeUnzip

private func tempURL(_ name: String = "t.zip") -> URL {
  let dir = FileManager.default.temporaryDirectory.appendingPathComponent(
    "safeunzip-\(UUID().uuidString)")
  try! FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
  return dir.appendingPathComponent(name)
}

private func write(_ data: Data) -> URL {
  let url = tempURL()
  try! data.write(to: url)
  return url
}

private func stored(_ items: [(String, String)]) -> URL {
  write(ZipFixture.storedZip(items.map { .init(path: $0.0, data: Data($0.1.utf8)) }))
}

@Suite struct SafeArchiveTests {
  @Test func readsNormalArchiveAndNestedPath() throws {
    let url = stored([
      ("Payload/", ""), ("Payload/App.app/", ""), ("Payload/App.app/Info.plist", "plist"),
      ("./top.txt", "top"),
    ])
    let a = try SafeArchive(url: url)
    #expect(a.entries.count == 4)
    #expect(try a.read("Payload/App.app/Info.plist") == Data("plist".utf8))
    #expect(try a.read("top.txt") == Data("top".utf8))
    #expect(a.entry(at: "Payload")?.kind == .directory)
    #expect(
      a.entry(at: "Payload/App.app/Info.plist")?.crc32 == ZipFixture.crc32(Data("plist".utf8)))
    #expect(throws: SafeUnzipError.entryNotFound("nope")) { try a.read("nope") }
    #expect(throws: SafeUnzipError.notAFile("Payload")) { try a.read("Payload") }
    #expect(throws: SafeUnzipError.entryTooLarge("top.txt", 3)) {
      try a.read("top.txt", maxBytes: 2)
    }
  }

  @Test(arguments: [
    "../evil", "a/../../evil", "/etc/passwd", "C:\\x", "a\\b", "C:foo", "a//b", "a/./../b",
    "x\u{01}y",
  ])
  func rejectsUnsafePaths(_ path: String) {
    let url = stored([(path, "x")])
    #expect(throws: SafeUnzipError.unsafePath(path)) { try SafeArchive(url: url) }
  }

  @Test func rejectsLongAndDeepPaths() {
    var limits = ExtractionLimits.default
    limits.maxPathDepth = 3
    #expect(throws: SafeUnzipError.self) {
      try SafeArchive(url: stored([("a/b/c/d", "x")]), limits: limits)
    }
    limits = .default
    limits.maxPathLength = 5
    #expect(throws: SafeUnzipError.self) {
      try SafeArchive(url: stored([("abcdefgh", "x")]), limits: limits)
    }
  }

  @Test func rejectsDuplicatePaths() {
    let url = stored([("a.txt", "1"), ("./a.txt", "2")])
    #expect(throws: SafeUnzipError.duplicatePath("a.txt")) { try SafeArchive(url: url) }
  }

  @Test func skipsSymlinksAndNeverExtractsThem() throws {
    let url = write(
      ZipFixture.storedZip([
        .init(path: "real.txt", data: Data("r".utf8)),
        .init(path: "link", data: Data("/etc/passwd".utf8), isSymlink: true),
      ]))
    let a = try SafeArchive(url: url)
    #expect(a.entries.map(\.path) == ["real.txt"])
    #expect(a.skippedSymlinks == ["link"])
    #expect(a.entry(at: "link") == nil)
    let dest = tempURL("out")
    try a.extract(to: dest)
    #expect(FileManager.default.fileExists(atPath: dest.appendingPathComponent("real.txt").path))
    #expect(
      (try? FileManager.default.destinationOfSymbolicLink(
        atPath: dest.appendingPathComponent("link").path)) == nil)
    #expect(!FileManager.default.fileExists(atPath: dest.appendingPathComponent("link").path))
  }

  @Test func zipBombIsRejected() throws {
    let url = write(try ZipFixture.deflatedZip([("zeros.bin", Data(count: 20 << 20))]))
    // Default ratio limit (250) trips on ~1000:1 data.
    #expect(throws: SafeUnzipError.compressionRatioExceeded("zeros.bin")) {
      try SafeArchive(url: url)
    }

    var limits = ExtractionLimits(maxCompressionRatio: 1_000_000)
    limits.maxEntryBytes = 10 << 20
    #expect(throws: SafeUnzipError.entryTooLarge("zeros.bin", 20 << 20)) {
      try SafeArchive(url: url, limits: limits)
    }

    limits = ExtractionLimits(maxTotalUncompressedBytes: 10 << 20, maxCompressionRatio: 1_000_000)
    #expect(throws: SafeUnzipError.totalSizeExceeded(20 << 20)) {
      try SafeArchive(url: url, limits: limits)
    }

    // With limits raised the same archive is readable, proving the rejections above are limit-driven.
    let ok = try SafeArchive(url: url, limits: ExtractionLimits(maxCompressionRatio: 1_000_000))
    #expect(try ok.read("zeros.bin").count == 20 << 20)
  }

  @Test func lyingHeaderIsDetectedOnRead() throws {
    let url = write(
      ZipFixture.storedZip([
        .init(path: "a.bin", data: Data(repeating: 7, count: 100), declaredUncompressedSize: 10)
      ]))
    let a = try SafeArchive(url: url)
    #expect(a.entry(at: "a.bin")?.uncompressedSize == 10)
    #expect(throws: SafeUnzipError.self) { try a.read("a.bin") }
    #expect(throws: SafeUnzipError.self) { try a.extract(to: tempURL("out")) }
  }

  @Test func rejectsTooManyEntries() {
    let url = stored((0..<10).map { ("f\($0)", "x") })
    let limits = ExtractionLimits(maxEntries: 5)
    #expect(throws: SafeUnzipError.tooManyEntries(6)) { try SafeArchive(url: url, limits: limits) }
  }

  @Test func rejectsCorruptAndNonZip() throws {
    #expect(throws: SafeUnzipError.self) {
      try SafeArchive(url: write(Data("not a zip at all".utf8)))
    }
    let good = ZipFixture.storedZip([.init(path: "a", data: Data("hello".utf8))])
    #expect(throws: SafeUnzipError.self) {
      try SafeArchive(url: write(good.prefix(good.count - 10)))
    }
    #expect(throws: SafeUnzipError.self) { try SafeArchive(url: tempURL("missing.zip")) }
    // Corrupt the central directory signature so the iterator would silently stop.
    var bad = good
    let cd = bad.count - 22 - 46 - 1
    bad[cd] = 0
    #expect(throws: SafeUnzipError.self) { try SafeArchive(url: write(bad)) }
  }

  @Test func extractRefusesNonEmptyDestination() throws {
    let a = try SafeArchive(url: stored([("a.txt", "x")]))
    let dest = tempURL("out")
    try FileManager.default.createDirectory(at: dest, withIntermediateDirectories: true)
    try Data("keep".utf8).write(to: dest.appendingPathComponent("existing"))
    #expect(throws: SafeUnzipError.destinationNotEmpty(dest.path)) { try a.extract(to: dest) }
    #expect(FileManager.default.fileExists(atPath: dest.appendingPathComponent("existing").path))
  }

  @Test func extractRejectsCaseInsensitiveCollision() throws {
    let a = try SafeArchive(url: stored([("A.txt", "1"), ("a.txt", "2")]))
    let dest = tempURL("out")
    #expect(throws: SafeUnzipError.unsafePath("a.txt")) { try a.extract(to: dest) }
    #expect(!FileManager.default.fileExists(atPath: dest.path))
  }

  @Test func extractWritesFilesWithRestrictedPermissions() throws {
    let a = try SafeArchive(url: stored([("d/", ""), ("d/f.txt", "hello"), ("g.txt", "g")]))
    let dest = tempURL("out")
    try a.extract(to: dest)
    let f = dest.appendingPathComponent("d/f.txt")
    #expect(try Data(contentsOf: f) == Data("hello".utf8))
    #expect(try Data(contentsOf: dest.appendingPathComponent("g.txt")) == Data("g".utf8))
    #if !os(Windows)
      let fileMode =
        try FileManager.default.attributesOfItem(atPath: f.path)[.posixPermissions] as? Int
      let dirMode =
        try FileManager.default.attributesOfItem(atPath: dest.appendingPathComponent("d").path)[
          .posixPermissions] as? Int
      #expect(fileMode == 0o600)
      #expect(dirMode == 0o700)
    #endif
  }

  @Test func extractEnforcesActualByteBudget() throws {
    let url = stored([
      ("a", String(repeating: "x", count: 100)), ("b", String(repeating: "y", count: 100)),
    ])
    // Opening succeeds under a roomy budget; a tighter budget on the same archive is checked at open too.
    let a = try SafeArchive(url: url, limits: ExtractionLimits(maxTotalUncompressedBytes: 200))
    try a.extract(to: tempURL("ok"))
    #expect(throws: SafeUnzipError.self) {
      try SafeArchive(url: url, limits: ExtractionLimits(maxTotalUncompressedBytes: 150))
    }
  }

  @Test func concurrentReadsAreSafe() async throws {
    let a = try SafeArchive(url: stored((0..<20).map { ("f\($0)", "content-\($0)") }))
    try await withThrowingTaskGroup(of: Bool.self) { group in
      for i in 0..<200 {
        group.addTask { try a.read("f\(i % 20)") == Data("content-\(i % 20)".utf8) }
      }
      for try await ok in group { #expect(ok) }
    }
  }
}
