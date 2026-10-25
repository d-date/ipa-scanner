import Foundation

public struct LoadCommand: Sendable, Equatable {
  public let cmd: UInt32
  public let name: String
  public let offset: UInt64
  public let size: UInt32
}

public struct Section: Sendable, Equatable {
  public let name: String
  public let segmentName: String
  public let offset: UInt32
  public let size: UInt64
}

public struct Segment: Sendable, Equatable {
  public let name: String
  public let vmAddress: UInt64
  public let vmSize: UInt64
  public let fileOffset: UInt64
  public let fileSize: UInt64
  public let maxProtection: Int32
  public let initialProtection: Int32
  public let sections: [Section]
}

public struct LinkedLibrary: Sendable, Equatable {
  public enum Kind: Sendable, Equatable { case normal, weak, reexport, lazy, upward }
  public let path: String
  public let kind: Kind
  public let currentVersion: String
  public let compatibilityVersion: String
}

public struct EncryptionInfo: Sendable, Equatable {
  public let cryptOffset: UInt32
  public let cryptSize: UInt32
  public let cryptID: UInt32
}

public struct BuildVersion: Sendable, Equatable {
  public let platform: UInt32
  public let platformName: String
  public let minOS: String
  public let sdk: String
}

public struct Symbol: Sendable, Equatable {
  public let name: String
  public let type: UInt8
  public let section: UInt8
  public let desc: UInt16
  public let value: UInt64
  public var isStab: Bool { type & 0xe0 != 0 }
  public var isExternal: Bool { type & 0x01 != 0 }
  public var isUndefined: Bool { type & 0x0e == 0 && !isStab }
}

public struct MachOSlice: Sendable {
  public static let maxLoadCommands: UInt32 = 10_000
  public static let maxSymbols: UInt64 = 10_000_000
  /// Total decoded symbol-name bytes per slice; bounds memory for overlapping, unterminated names.
  public static let maxSymbolNameBytes = 256 << 20

  public let fileOffset: UInt64
  public let size: UInt64
  public let cpuType: Int32
  public let cpuSubtype: Int32
  public let is64Bit: Bool
  public let fileType: UInt32
  public let flags: UInt32
  public let loadCommands: [LoadCommand]
  public let segments: [Segment]
  public let linkedLibraries: [LinkedLibrary]
  public let rpaths: [String]
  public let encryptionInfo: [EncryptionInfo]
  public let minimumOS: BuildVersion?
  public let uuid: String?
  public let symbols: [Symbol]
  public let codeSignature: CodeSignature?
  public let parseWarnings: [String]

  public var architecture: String {
    let sub = cpuSubtype & 0x00ff_ffff  // strip capability bits
    switch cpuType {
    case 0x0100_000c: return sub == 2 ? "arm64e" : "arm64"
    case 12:
      if sub == 9 { return "armv7" }
      if sub == 11 { return "armv7s" }
    case 0x0100_0007: return "x86_64"
    case 7: return "i386"
    default: break
    }
    return "cpu(\(cpuType),\(cpuSubtype))"
  }

  public var isPIE: Bool { flags & 0x20_0000 != 0 }
  public var allowsStackExecution: Bool { flags & 0x2_0000 != 0 }
  public var hasNoHeapExecution: Bool { flags & 0x100_0000 != 0 }
  public var isEncrypted: Bool { encryptionInfo.contains { $0.cryptID != 0 } }

  public var encryptedFileRanges: [Range<UInt64>] {
    encryptionInfo.compactMap { e in
      guard e.cryptID != 0, e.cryptSize > 0 else { return nil }
      let (lo, o1) = fileOffset.addingReportingOverflow(UInt64(e.cryptOffset))
      let (hi, o2) = lo.addingReportingOverflow(UInt64(e.cryptSize))
      return o1 || o2 ? nil : lo..<hi
    }
  }

  public var importedSymbols: Set<String> {
    Set(symbols.lazy.filter { $0.isUndefined && $0.isExternal }.map(\.name))
  }

  /// Stab entries that carry debug information. N_OPT (0x3c) is excluded: ld emits one
  /// (`radr://5614542`) into virtually every binary, stripped or not.
  public var debugStabs: [Symbol] { symbols.filter { $0.isStab && $0.type != 0x3c } }
  public var hasDebugSymbols: Bool { symbols.contains { $0.isStab && $0.type != 0x3c } }

  /// `file` is the whole-file reader; `fileOffset`/`size` were already validated against it.
  init(file: Reader, fileOffset: UInt64, size: UInt64) throws {
    let magic = try file.sub(fileOffset, size, bigEndian: false).u32(0)
    let big: Bool
    switch magic {
    case 0xfeed_face: (is64Bit, big) = (false, false)
    case 0xfeed_facf: (is64Bit, big) = (true, false)
    case 0xcefa_edfe: (is64Bit, big) = (false, true)
    case 0xcffa_edfe: (is64Bit, big) = (true, true)
    default: throw MachOError.invalidMagic(magic)
    }
    let r = try file.sub(fileOffset, size, bigEndian: big)
    self.fileOffset = fileOffset
    self.size = size
    cpuType = Int32(bitPattern: try r.u32(4))
    cpuSubtype = Int32(bitPattern: try r.u32(8))
    fileType = try r.u32(12)
    let ncmds = try r.u32(16)
    let sizeofcmds = try r.u32(20)
    flags = try r.u32(24)
    let headerSize: UInt64 = is64Bit ? 32 : 28
    _ = try r.u32(headerSize - 4)
    guard ncmds <= Self.maxLoadCommands else { throw MachOError.tooManyLoadCommands(ncmds) }
    let cmds = try r.sub(headerSize, UInt64(sizeofcmds))

    var lcs: [LoadCommand] = []
    var segs: [Segment] = []
    var libs: [LinkedLibrary] = []
    var rps: [String] = []
    var encs: [EncryptionInfo] = []
    var syms: [Symbol] = []
    var buildVersion: BuildVersion?
    var minVersion: BuildVersion?
    var uuidString: String?
    var signature: CodeSignature?
    var warnings: [String] = []
    var sawSymtab = false
    var sawSignature = false

    var off: UInt64 = 0
    for _ in 0..<ncmds {
      guard cmds.size - off >= 8 else { throw MachOError.truncated("load command header") }
      let cmd = try cmds.u32(off)
      let cmdsize = try cmds.u32(off + 4)
      guard cmdsize >= 8, UInt64(cmdsize) <= cmds.size - off else {
        throw MachOError.malformed(
          "invalid cmdsize \(cmdsize) for command 0x\(String(cmd, radix: 16))")
      }
      let name = Self.commandName(cmd)
      lcs.append(LoadCommand(cmd: cmd, name: name, offset: headerSize + off, size: cmdsize))
      let c = try cmds.sub(off, UInt64(cmdsize))
      off += UInt64(cmdsize)
      do {
        switch cmd {
        case 0x1, 0x19: segs.append(try Self.segment(c, is64: cmd == 0x19))
        case 0xc: libs.append(try Self.dylib(c, .normal))
        case 0x8000_0018: libs.append(try Self.dylib(c, .weak))
        case 0x8000_001f: libs.append(try Self.dylib(c, .reexport))
        case 0x20: libs.append(try Self.dylib(c, .lazy))
        case 0x8000_0023: libs.append(try Self.dylib(c, .upward))
        case 0x8000_001c:
          let p = try c.u32(8)
          guard let s = c.cString(UInt64(p)) else { throw MachOError.malformed("rpath offset") }
          rps.append(s)
        case 0x1b: uuidString = Self.uuid(try c.bytes(8, 16))
        case 0x21, 0x2c:
          encs.append(
            EncryptionInfo(
              cryptOffset: try c.u32(8), cryptSize: try c.u32(12), cryptID: try c.u32(16)))
        case 0x32:
          let p = try c.u32(8)
          buildVersion = BuildVersion(
            platform: p, platformName: Self.platformName(p),
            minOS: Self.version(try c.u32(12)), sdk: Self.version(try c.u32(16)))
        case 0x24, 0x25, 0x2f, 0x30:
          let p: UInt32 = cmd == 0x24 ? 1 : cmd == 0x25 ? 2 : cmd == 0x2f ? 3 : 4
          minVersion = BuildVersion(
            platform: p, platformName: Self.platformName(p),
            minOS: Self.version(try c.u32(8)), sdk: Self.version(try c.u32(12)))
        // Only the first LC_SYMTAB / LC_CODE_SIGNATURE is honoured (as dyld does); repeats would
        // let a crafted binary multiply the parsing work.
        case 0x2 where !sawSymtab:
          sawSymtab = true
          syms = try Self.symbols(
            r, symoff: try c.u32(8), nsyms: try c.u32(12), stroff: try c.u32(16),
            strsize: try c.u32(20),
            is64: is64Bit, warnings: &warnings)
        case 0x2,
          0x1d where sawSignature:
          warnings.append("\(name): duplicate command ignored")
        case 0x1d:
          sawSignature = true
          let sb = try r.sub(UInt64(try c.u32(8)), UInt64(try c.u32(12)), bigEndian: true)
          signature = try CodeSignature(superBlob: sb)
        default: break
        }
      } catch {
        warnings.append("\(name): \(error)")
      }
    }
    loadCommands = lcs
    segments = segs
    linkedLibraries = libs
    rpaths = rps
    encryptionInfo = encs
    minimumOS = buildVersion ?? minVersion
    uuid = uuidString
    symbols = syms
    codeSignature = signature
    parseWarnings = warnings
  }

  private static func segment(_ c: Reader, is64: Bool) throws -> Segment {
    let hdr: UInt64 = is64 ? 72 : 56
    let secSize: UInt64 = is64 ? 80 : 68
    let nsects = UInt64(try c.u32(is64 ? 64 : 48))
    guard c.size >= hdr, nsects <= (c.size - hdr) / secSize else {
      throw MachOError.malformed("section count \(nsects) exceeds command size")
    }
    var sections: [Section] = []
    for i in 0..<nsects {
      let s = hdr + i * secSize
      sections.append(
        Section(
          name: try c.fixedString(s, 16), segmentName: try c.fixedString(s + 16, 16),
          offset: try c.u32(s + (is64 ? 48 : 40)),
          size: is64 ? try c.u64(s + 40) : UInt64(try c.u32(s + 36))))
    }
    func word(_ o: UInt64) throws -> UInt64 { is64 ? try c.u64(o) : UInt64(try c.u32(o)) }
    let w: UInt64 = is64 ? 8 : 4
    return Segment(
      name: try c.fixedString(8, 16), vmAddress: try word(24), vmSize: try word(24 + w),
      fileOffset: try word(24 + 2 * w), fileSize: try word(24 + 3 * w),
      maxProtection: Int32(bitPattern: try c.u32(24 + 4 * w)),
      initialProtection: Int32(bitPattern: try c.u32(28 + 4 * w)), sections: sections)
  }

  private static func dylib(_ c: Reader, _ kind: LinkedLibrary.Kind) throws -> LinkedLibrary {
    guard let path = c.cString(UInt64(try c.u32(8))) else {
      throw MachOError.malformed("dylib name offset")
    }
    return LinkedLibrary(
      path: path, kind: kind, currentVersion: version(try c.u32(16)),
      compatibilityVersion: version(try c.u32(20)))
  }

  private static func symbols(
    _ r: Reader, symoff: UInt32, nsyms: UInt32, stroff: UInt32, strsize: UInt32, is64: Bool,
    warnings: inout [String]
  ) throws -> [Symbol] {
    let entSize: UInt64 = is64 ? 16 : 12
    let symoff = UInt64(symoff)
    let stroff = UInt64(stroff)
    guard symoff <= r.size, stroff <= r.size else {
      warnings.append("LC_SYMTAB: table offsets outside slice")
      return []
    }
    var count = UInt64(nsyms)
    if count > maxSymbols {
      warnings.append("LC_SYMTAB: nsyms \(count) capped at \(maxSymbols)")
      count = maxSymbols
    }
    let available = (r.size - symoff) / entSize
    if count > available {
      warnings.append("LC_SYMTAB: symbol table truncated (\(count) declared, \(available) fit)")
      count = available
    }
    let strLen = min(UInt64(strsize), r.size - stroff)
    if strLen < UInt64(strsize) { warnings.append("LC_SYMTAB: string table truncated") }
    let strings = try r.sub(stroff, strLen)
    var badIndex = false
    var budgetExceeded = false
    var nameBytes = 0
    var names: [UInt64: String] = [:]
    var out: [Symbol] = []
    out.reserveCapacity(Int(count))
    for i in 0..<count {
      let e = symoff + i * entSize
      let strx = UInt64(try r.u32(e))
      var name = ""
      if let cached = names[strx] {
        name = cached
      } else if nameBytes >= maxSymbolNameBytes {
        budgetExceeded = true
      } else if let s = strings.cString(strx) {
        name = s
        names[strx] = s
        nameBytes += s.utf8.count
      } else {
        badIndex = true
      }
      out.append(
        Symbol(
          name: name, type: try r.u8(e + 4), section: try r.u8(e + 5), desc: try r.u16(e + 6),
          value: is64 ? try r.u64(e + 8) : UInt64(try r.u32(e + 8))))
    }
    if badIndex { warnings.append("LC_SYMTAB: symbol name index outside string table") }
    if budgetExceeded {
      warnings.append("LC_SYMTAB: symbol names beyond \(maxSymbolNameBytes) bytes not decoded")
    }
    return out
  }

  private static func version(_ v: UInt32) -> String { "\(v >> 16).\((v >> 8) & 0xff).\(v & 0xff)" }

  private static func uuid(_ b: Data) -> String {
    let hex = b.map { ($0 < 16 ? "0" : "") + String($0, radix: 16, uppercase: true) }
    return [hex[0..<4], hex[4..<6], hex[6..<8], hex[8..<10], hex[10..<16]].map { $0.joined() }
      .joined(separator: "-")
  }

  private static func platformName(_ p: UInt32) -> String {
    let names: [UInt32: String] = [
      1: "macos", 2: "ios", 3: "tvos", 4: "watchos", 5: "bridgeos", 6: "maccatalyst",
      7: "iossimulator",
      8: "tvossimulator", 9: "watchossimulator", 10: "driverkit", 11: "visionos",
      12: "visionossimulator",
    ]
    return names[p] ?? "platform(\(p))"
  }

  private static let commandNames: [UInt32: String] = [
    0x1: "LC_SEGMENT", 0x2: "LC_SYMTAB", 0x4: "LC_THREAD", 0x5: "LC_UNIXTHREAD", 0xb: "LC_DYSYMTAB",
    0xc: "LC_LOAD_DYLIB", 0xd: "LC_ID_DYLIB", 0xe: "LC_LOAD_DYLINKER", 0xf: "LC_ID_DYLINKER",
    0x19: "LC_SEGMENT_64", 0x1a: "LC_ROUTINES_64", 0x1b: "LC_UUID", 0x1d: "LC_CODE_SIGNATURE",
    0x1e: "LC_SEGMENT_SPLIT_INFO", 0x20: "LC_LAZY_LOAD_DYLIB", 0x21: "LC_ENCRYPTION_INFO",
    0x22: "LC_DYLD_INFO", 0x24: "LC_VERSION_MIN_MACOSX", 0x25: "LC_VERSION_MIN_IPHONEOS",
    0x26: "LC_FUNCTION_STARTS", 0x27: "LC_DYLD_ENVIRONMENT", 0x29: "LC_DATA_IN_CODE",
    0x2a: "LC_SOURCE_VERSION", 0x2b: "LC_DYLIB_CODE_SIGN_DRS", 0x2c: "LC_ENCRYPTION_INFO_64",
    0x2d: "LC_LINKER_OPTION", 0x2e: "LC_LINKER_OPTIMIZATION_HINT", 0x2f: "LC_VERSION_MIN_TVOS",
    0x30: "LC_VERSION_MIN_WATCHOS", 0x32: "LC_BUILD_VERSION", 0x8000_0018: "LC_LOAD_WEAK_DYLIB",
    0x8000_001c: "LC_RPATH", 0x8000_001f: "LC_REEXPORT_DYLIB", 0x8000_0022: "LC_DYLD_INFO_ONLY",
    0x8000_0023: "LC_LOAD_UPWARD_DYLIB", 0x8000_0028: "LC_MAIN",
    0x8000_0033: "LC_DYLD_EXPORTS_TRIE",
    0x8000_0034: "LC_DYLD_CHAINED_FIXUPS",
  ]

  private static func commandName(_ cmd: UInt32) -> String {
    commandNames[cmd] ?? "0x" + String(cmd, radix: 16)
  }
}
