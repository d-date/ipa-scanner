import Crypto
import Foundation
import MachOInspector
import SafeUnzip

public enum ScanError: Error, CustomStringConvertible {
  case notAnIPA(String)
  case invalidInfoPlist(String)
  case archive(SafeUnzipError)
  case acquisition(String)
  case io(String)

  public var description: String {
    switch self {
    case .notAnIPA(let m): "Not a valid IPA: \(m)"
    case .invalidInfoPlist(let m): "Invalid Info.plist: \(m)"
    case .archive(let e): "Unsafe or corrupt archive: \(e)"
    case .acquisition(let m): "IPA acquisition failed: \(m)"
    case .io(let m): "I/O error: \(m)"
    }
  }
}

/// Everything a plugin may look at. Built once per scan from a validated archive; plugins only read from it.
public final class ScanContext: @unchecked Sendable {
  public let archive: SafeArchive
  public let ipaPath: URL
  public let ipaSHA256: String
  /// e.g. `Payload/App.app` (no trailing slash).
  public let appRoot: String
  public let infoPlist: [String: Any]
  public let mainExecutablePath: String?
  /// Limit for any single plist/text file plugins parse.
  public let maxParseBytes: UInt64 = 16 << 20
  /// Limit for any single Mach-O loaded into memory.
  public let maxBinaryBytes: UInt64 = 512 << 20
  /// Cumulative decompression budget across all plugin reads (overlapping zip entries can make a small
  /// IPA decompress the same data repeatedly).
  public let maxTotalReadBytes: UInt64

  private var totalRead: UInt64 = 0

  private let lock = NSLock()
  private var machOCache: [String: Result<MachOFile, Error>] = [:]

  public init(ipaPath: URL, limits: ExtractionLimits = .default) throws {
    self.ipaPath = ipaPath
    maxTotalReadBytes = limits.maxTotalUncompressedBytes * 2
    do {
      archive = try SafeArchive(url: ipaPath, limits: limits)
    } catch let e as SafeUnzipError {
      throw ScanError.archive(e)
    }
    ipaSHA256 = try Self.sha256(of: ipaPath)

    // Main app bundle: the shallowest Payload/<name>.app directory.
    let roots = Set(
      archive.entries.compactMap { entry -> String? in
        let parts = entry.path.split(separator: "/")
        // Require content below the bundle so a stray file named `Payload/X.app` cannot block the scan.
        guard parts.count >= 3, parts[0] == "Payload", parts[1].hasSuffix(".app") else {
          return nil
        }
        return "Payload/\(parts[1])"
      })
    guard roots.count == 1, let root = roots.first else {
      throw ScanError.notAnIPA(
        roots.isEmpty
          ? "no Payload/*.app found" : "multiple app bundles in Payload: \(roots.sorted())")
    }
    appRoot = root

    let plistPath = "\(root)/Info.plist"
    guard archive.entry(at: plistPath) != nil else {
      throw ScanError.notAnIPA("\(plistPath) missing")
    }
    let data: Data
    do {
      data = try archive.read(plistPath, maxBytes: maxParseBytes)
    } catch let e as SafeUnzipError {
      throw ScanError.archive(e)
    }
    guard let plist = Self.parsePlist(data) as? [String: Any] else {
      throw ScanError.invalidInfoPlist("\(plistPath) is not a dictionary property list")
    }
    infoPlist = plist
    if let exe = plist["CFBundleExecutable"] as? String, !exe.isEmpty, !exe.contains("/"),
      exe != ".."
    {
      mainExecutablePath = "\(root)/\(exe)"
    } else {
      mainExecutablePath = nil
    }
  }

  /// Parses XML or binary plists; returns nil for anything malformed.
  public static func parsePlist(_ data: Data) -> Any? {
    try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)
  }

  public func read(_ path: String, maxBytes: UInt64? = nil) throws -> Data {
    let data = try archive.read(path, maxBytes: maxBytes ?? maxParseBytes)
    lock.lock()
    defer { lock.unlock() }
    totalRead += UInt64(data.count)
    guard totalRead <= maxTotalReadBytes else {
      throw ScanError.archive(.totalSizeExceeded(totalRead))
    }
    return data
  }

  public func plist(at path: String) -> [String: Any]? {
    guard let data = try? read(path) else { return nil }
    return Self.parsePlist(data) as? [String: Any]
  }

  /// Parsed Mach-O, cached; errors are cached too so every plugin sees the same failure reason.
  public func machO(at path: String) -> Result<MachOFile, Error> {
    lock.lock()
    defer { lock.unlock() }
    if let cached = machOCache[path] { return cached }
    lock.unlock()
    let result = Result { try MachOFile(data: try read(path, maxBytes: maxBinaryBytes)) }
    lock.lock()
    machOCache[path] = result
    return result
  }

  /// Entries below `prefix/` (direct and nested).
  public func entries(under prefix: String) -> [ArchiveEntry] {
    archive.entries.filter { $0.path.hasPrefix(prefix + "/") }
  }

  public static func sha256(of url: URL) throws -> String {
    guard let handle = try? FileHandle(forReadingFrom: url) else {
      throw ScanError.io("cannot open \(url.path)")
    }
    defer { try? handle.close() }
    var hasher = SHA256()
    while let chunk = try handle.read(upToCount: 1 << 20), !chunk.isEmpty {
      hasher.update(data: chunk)
    }
    return hasher.finalize().map { String(format: "%02x", $0) }.joined()
  }

  public static func sha256(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
  }
}
