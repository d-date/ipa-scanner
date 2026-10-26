import Foundation
import Testing
import ZipFixtures

@testable import SafeUnzip

#if canImport(Glibc)
  import Glibc
#endif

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
    "x\u{01}y", "a\u{200C}b", "\u{FEFF}x", "d/\u{E0001}y", "a\u{AD}b", "a/\u{301}b", "a/b/\u{301}c",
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

  @Test func lyingStoredSizeIsRejectedAtOpen() {
    let url = write(
      ZipFixture.storedZip([
        .init(path: "a.bin", data: Data(repeating: 7, count: 100), declaredUncompressedSize: 10)
      ]))
    #expect(throws: SafeUnzipError.self) { try SafeArchive(url: url) }
  }

  @Test(arguments: [10, 200] as [UInt32])
  func lyingDeflatedSizeIsDetectedOnReadAndExtract(declared: UInt32) throws {
    let url = write(
      ZipFixture.zip([
        .init(
          path: "a.bin", data: Data(repeating: 7, count: 100), declaredUncompressedSize: declared,
          method: .deflated)
      ]))
    let a = try SafeArchive(url: url)
    #expect(a.entry(at: "a.bin")?.uncompressedSize == UInt64(declared))
    #expect(throws: SafeUnzipError.sizeMismatch("a.bin")) { try a.read("a.bin") }
    let dest = tempURL("out")
    #expect(throws: SafeUnzipError.sizeMismatch("a.bin")) { try a.extract(to: dest) }
    #expect(!FileManager.default.fileExists(atPath: dest.path))
  }

  @Test func crcMismatchIsReportedOnReadAndExtract() throws {
    let zip = ZipFixture.zip([.init(path: "a.txt", data: Data("hello".utf8), crc: 0x1234_5678)])
    let a = try SafeArchive(url: write(zip))
    #expect(throws: SafeUnzipError.crcMismatch("a.txt")) { try a.read("a.txt") }
    let dest = tempURL("out")
    #expect(throws: SafeUnzipError.crcMismatch("a.txt")) { try a.extract(to: dest) }
    #expect(!FileManager.default.fileExists(atPath: dest.path))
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
    // Corrupt the central directory signature.
    var bad = good
    let cd = bad.count - 22 - 46 - 1
    bad[cd] = 0
    #expect(throws: SafeUnzipError.self) { try SafeArchive(url: write(bad)) }
  }

  @Test func extractRefusesExistingDestination() throws {
    let a = try SafeArchive(url: stored([("a.txt", "x")]))
    let dest = tempURL("out")
    try FileManager.default.createDirectory(at: dest, withIntermediateDirectories: true)
    try Data("keep".utf8).write(to: dest.appendingPathComponent("existing"))
    #expect(throws: SafeUnzipError.destinationExists(dest.path)) { try a.extract(to: dest) }
    #expect(FileManager.default.fileExists(atPath: dest.appendingPathComponent("existing").path))
    // An empty directory is refused too: the destination must be created by `extract`.
    let empty = tempURL("empty")
    try FileManager.default.createDirectory(at: empty, withIntermediateDirectories: true)
    #expect(throws: SafeUnzipError.destinationExists(empty.path)) { try a.extract(to: empty) }
  }

  @Test func extractRefusesSymlinkDestination() throws {
    let a = try SafeArchive(url: stored([("a.txt", "x")]))
    let target = tempURL("target")
    try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true)
    let link = tempURL("link")
    try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)
    #expect(throws: SafeUnzipError.destinationExists(link.path)) { try a.extract(to: link) }
    #expect(try FileManager.default.contentsOfDirectory(atPath: target.path).isEmpty)
  }

  @Test func extractFailureRemovesOnlyItsOwnOutput() throws {
    let zip = ZipFixture.zip([
      .init(path: "d/ok.txt", data: Data("fine".utf8)),
      .init(path: "d/bad.txt", data: Data("bad".utf8), crc: 1),
    ])
    let a = try SafeArchive(url: write(zip))
    let parent = tempURL("parent").deletingLastPathComponent()
    let sibling = parent.appendingPathComponent("sibling")
    try FileManager.default.createDirectory(at: sibling, withIntermediateDirectories: true)
    try Data("mine".utf8).write(to: sibling.appendingPathComponent("file"))
    #expect(throws: SafeUnzipError.crcMismatch("d/bad.txt")) {
      try a.extract(to: parent.appendingPathComponent("out"))
    }
    #expect(!FileManager.default.fileExists(atPath: parent.appendingPathComponent("out").path))
    #expect(FileManager.default.fileExists(atPath: sibling.appendingPathComponent("file").path))
  }

  // Finding 3: a parent replaced by a symlink after creation must not redirect writes.
  @Test func extractionTreeIgnoresParentReplacedBySymlink() throws {
    let base = tempURL("base").deletingLastPathComponent()
    let dest = base.appendingPathComponent("dest")
    let outside = base.appendingPathComponent("outside")
    try FileManager.default.createDirectory(at: dest, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: true)
    let root = open(dest.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
    defer { close(root) }
    var tree = ExtractionTree(root: root)
    try tree.createFile(["d", "first"]) { _ in }
    let d = dest.appendingPathComponent("d")
    try FileManager.default.removeItem(at: d)
    try FileManager.default.createSymbolicLink(at: d, withDestinationURL: outside)
    #expect(throws: SafeUnzipError.self) { try tree.createFile(["d", "evil"]) { _ in } }
    #expect(try FileManager.default.contentsOfDirectory(atPath: outside.path).isEmpty)
  }

  // Finding 4: rollback removes only what the tree created.
  @Test func rollbackKeepsForeignFiles() throws {
    let dest = tempURL("dest")
    try FileManager.default.createDirectory(at: dest, withIntermediateDirectories: true)
    let root = open(dest.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
    defer { close(root) }
    var tree = ExtractionTree(root: root)
    try tree.createFile(["a", "b", "mine"]) { _ in }
    try Data("theirs".utf8).write(to: dest.appendingPathComponent("foreign"))
    try Data("theirs".utf8).write(to: dest.appendingPathComponent("a/foreign"))
    _ = tree.rollback()
    let fm = FileManager.default
    #expect(fm.fileExists(atPath: dest.appendingPathComponent("foreign").path))
    #expect(fm.fileExists(atPath: dest.appendingPathComponent("a/foreign").path))
    #expect(!fm.fileExists(atPath: dest.appendingPathComponent("a/b").path))
  }

  // Rollback must not delete an object another process swapped in under a created name.
  @Test func rollbackLeavesReplacedFilesAndDirectories() throws {
    let dest = tempURL("dest")
    let fm = FileManager.default
    try fm.createDirectory(at: dest, withIntermediateDirectories: true)
    let root = open(dest.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
    defer { close(root) }
    var tree = ExtractionTree(root: root)
    try tree.createFile(["a", "f"]) { _ in }
    try tree.createFile(["b", "c", "g"]) { _ in }
    // Atomic renames keep the old inode alive until the swap, so the new identity differs.
    try Data("theirs".utf8).write(to: dest.appendingPathComponent("f.new"))
    #expect(
      rename(dest.appendingPathComponent("f.new").path, dest.appendingPathComponent("a/f").path)
        == 0)
    try fm.createDirectory(
      at: dest.appendingPathComponent("c.new"), withIntermediateDirectories: true)
    try fm.createDirectory(
      at: dest.appendingPathComponent("c.new/x"), withIntermediateDirectories: true)
    try fm.removeItem(at: dest.appendingPathComponent("b/c/g"))
    #expect(
      rename(dest.appendingPathComponent("c.new").path, dest.appendingPathComponent("b/c").path)
        == 0)
    let left = tree.rollback()
    #expect(Set(left) == ["a/f", "b/c", "b/c/g"])  // g lost its created parent
    #expect(try Data(contentsOf: dest.appendingPathComponent("a/f")) == Data("theirs".utf8))
    #expect(fm.fileExists(atPath: dest.appendingPathComponent("b/c/x").path))
  }

  // Finding 5: collisions are rejected when opening, so read and extract agree.
  @Test(
    arguments: [
      [("A/x", "1"), ("a/y", "2")],
      [("A", "1"), ("a/b", "2")],
      [("a", "1"), ("a/b", "2")],
      [("a/b", "2"), ("a", "1")],
      [("A.txt", "1"), ("a.txt", "2")],
      [("caf\u{E9}", "1"), ("cafe\u{301}", "2")],
      [("D/", ""), ("d/", "")],
      [("\u{E9}/x", "1"), ("e\u{301}/y", "2")],
    ] as [[(String, String)]])
  func rejectsNamespaceCollisions(_ items: [(String, String)]) {
    #expect(throws: SafeUnzipError.self) { try SafeArchive(url: stored(items)) }
  }

  @Test func acceptsSharedImplicitParentsAndExplicitDirectories() throws {
    let a = try SafeArchive(url: stored([("a/b/c", "1"), ("a/b/", ""), ("a/d", "2")]))
    #expect(a.entries.count == 3)
  }

  // Finding 7: implicit parents count against maxEntries.
  @Test func implicitParentsCountAgainstMaxEntries() {
    let deep = (0..<40).map { i in
      (
        ([String](repeating: "d\(i)", count: 1) + (0..<9).map { "s\($0)" }).joined(separator: "/")
          + "/f", "x"
      )
    }
    let limits = ExtractionLimits(maxEntries: 100)
    #expect(deep.count < limits.maxEntries)
    #expect(throws: SafeUnzipError.self) { try SafeArchive(url: stored(deep), limits: limits) }
    #expect(throws: Never.self) { try SafeArchive(url: stored(deep)) }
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
    let a = try SafeArchive(
      url: write(
        ZipFixture.zip(
          (0..<20).map {
            .init(
              path: "f\($0)", data: Data("content-\($0)".utf8),
              method: $0 % 2 == 0 ? .deflated : .stored)
          })))
    try await withThrowingTaskGroup(of: Bool.self) { group in
      for i in 0..<200 {
        group.addTask { try a.read("f\(i % 20)") == Data("content-\(i % 20)".utf8) }
      }
      for try await ok in group { #expect(ok) }
    }
  }
}
