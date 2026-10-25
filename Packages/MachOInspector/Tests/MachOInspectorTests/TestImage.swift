import Foundation

/// Byte writer; little-endian by default.
struct Bytes {
  var d = Data()
  var be = false
  mutating func u8(_ v: UInt8) { d.append(v) }
  mutating func int(_ v: UInt64, _ n: Int) {
    for i in 0..<n {
      let shift = be ? 8 * (n - 1 - i) : 8 * i
      d.append(UInt8((v >> UInt64(shift)) & 0xff))
    }
  }
  mutating func u16(_ v: UInt16) { int(UInt64(v), 2) }
  mutating func u32(_ v: UInt32) { int(UInt64(v), 4) }
  mutating func u64(_ v: UInt64) { int(v, 8) }
  mutating func fixed(_ s: String, _ n: Int) {
    var b = Array(s.utf8.prefix(n))
    b += [UInt8](repeating: 0, count: n - b.count)
    d.append(contentsOf: b)
  }
  mutating func cstr(_ s: String) { d.append(contentsOf: Array(s.utf8)); d.append(0) }
  mutating func pad(to n: Int) { if d.count < n { d.append(Data(count: n - d.count)) } }
}

func le(_ f: (inout Bytes) -> Void) -> Data { var b = Bytes(); f(&b); return b.d }
func be(_ f: (inout Bytes) -> Void) -> Data { var b = Bytes(); b.be = true; f(&b); return b.d }

func patch(_ data: inout Data, at off: Int, u32 v: UInt32, bigEndian: Bool = false) {
  for i in 0..<4 {
    let shift = bigEndian ? 8 * (3 - i) : 8 * i
    data[data.startIndex + off + i] = UInt8((v >> UInt32(shift)) & 0xff)
  }
}

func u32LE(_ d: Data, _ off: Int) -> UInt32 {
  (0..<4).reduce(0) { $0 | UInt32(d[d.startIndex + off + $1]) << UInt32(8 * $1) }
}

let entitlementsXML = "<plist><dict><key>get-task-allow</key><true/></dict></plist>"

/// Synthesizes a 64-bit little-endian Mach-O. Commands live below `payloadOffset`, payload above.
struct TestImage {
  static let payloadOffset = 0x400

  var cpuType: UInt32 = 0x0100_000c
  var cpuSubtype: UInt32 = 0
  var fileType: UInt32 = 2
  var flags: UInt32 = 0x20_0085
  var cryptID: UInt32?
  var symbols: [(name: String, type: UInt8)] = []
  var signature: Data?

  static let sampleSymbols: [(name: String, type: UInt8)] = [
    ("___stack_chk_fail", 0x01), ("_objc_release", 0x01), ("_main", 0x0f), ("_stab_fun", 0x24),
  ]

  func data() -> Data {
    var strtab = Bytes()
    strtab.u8(0)
    var nlist = Bytes()
    for s in symbols {
      nlist.u32(UInt32(strtab.d.count))
      nlist.u8(s.type); nlist.u8(s.type & 0x0e == 0 ? 0 : 1); nlist.u16(0); nlist.u64(0x1000)
      strtab.cstr(s.name)
    }
    let symoff = Self.payloadOffset
    let stroff = symoff + nlist.d.count
    let sigoff = stroff + strtab.d.count

    var cmds: [Data] = []
    cmds.append(le { b in
      b.u32(0x19); b.u32(72 + 80); b.fixed("__TEXT", 16)
      b.u64(0x1_0000_0000); b.u64(0x4000); b.u64(0); b.u64(0x4000); b.u32(5); b.u32(5); b.u32(1); b.u32(0)
      b.fixed("__text", 16); b.fixed("__TEXT", 16); b.u64(0x1_0000_1000); b.u64(0x20)
      b.u32(0x1000); b.u32(0); b.u32(0); b.u32(0); b.u32(0); b.u32(0); b.u32(0); b.u32(0)
    })
    for (cmd, path, cur) in [(UInt32(0xc), "/usr/lib/libSystem.B.dylib", UInt32(0x4c_0000 | 0x0501)),
                             (0x8000_0018, "/System/Library/Frameworks/UIKit.framework/UIKit", 0x10_0000)] {
      cmds.append(le { b in
        let size = (24 + path.utf8.count + 1 + 7) & ~7
        b.u32(cmd); b.u32(UInt32(size)); b.u32(24); b.u32(2); b.u32(cur); b.u32(0x01_0000)
        b.cstr(path); b.pad(to: size)
      })
    }
    cmds.append(le { b in
      b.u32(0x8000_001c); b.u32(40); b.u32(12); b.cstr("@executable_path/Frameworks"); b.pad(to: 40)
    })
    cmds.append(le { b in
      b.u32(0x1b); b.u32(24)
      b.d.append(contentsOf: (0..<16).map { UInt8(0xa0 + $0) })
    })
    cmds.append(le { b in
      b.u32(0x32); b.u32(24); b.u32(2); b.u32(0x0f_0000); b.u32(0x11_0001); b.u32(0)
    })
    if let cryptID {
      cmds.append(le { b in
        b.u32(0x2c); b.u32(24); b.u32(0x1000); b.u32(0x2000); b.u32(cryptID); b.u32(0)
      })
    }
    if !symbols.isEmpty {
      cmds.append(le { b in
        b.u32(0x2); b.u32(24); b.u32(UInt32(symoff)); b.u32(UInt32(symbols.count))
        b.u32(UInt32(stroff)); b.u32(UInt32(strtab.d.count))
      })
    }
    if let signature {
      cmds.append(le { b in
        b.u32(0x1d); b.u32(16); b.u32(UInt32(sigoff)); b.u32(UInt32(signature.count))
      })
    }
    let body = cmds.reduce(Data(), +)
    var out = le { b in
      b.u32(0xfeed_facf); b.u32(cpuType); b.u32(cpuSubtype); b.u32(fileType)
      b.u32(UInt32(cmds.count)); b.u32(UInt32(body.count)); b.u32(flags); b.u32(0)
    }
    out += body
    precondition(out.count <= Self.payloadOffset)
    out.append(Data(count: Self.payloadOffset - out.count))
    out += nlist.d + strtab.d
    if let signature { out += signature }
    return out
  }
}

func codeDirectory(identifier: String, team: String) -> Data {
  var tail = Bytes()
  tail.cstr(identifier)
  let teamOffset = 88 + tail.d.count
  tail.cstr(team)
  let hashOffset = 88 + tail.d.count
  tail.d.append(Data(count: 2 * 32))
  var b = Bytes(); b.be = true
  b.u32(0xfade_0c02); b.u32(UInt32(88 + tail.d.count)); b.u32(0x20400); b.u32(0x0002_0000)
  b.u32(UInt32(hashOffset)); b.u32(88); b.u32(0); b.u32(2); b.u32(0x2000)
  b.u8(32); b.u8(2); b.u8(0); b.u8(12); b.u32(0)
  b.u32(0); b.u32(UInt32(teamOffset)); b.u32(0); b.u64(0)
  b.u64(0); b.u64(0x4000); b.u64(1)
  return b.d + tail.d
}

func simpleBlob(magic: UInt32, payload: Data) -> Data {
  be { b in b.u32(magic); b.u32(UInt32(8 + payload.count)) } + payload
}

func superBlob(_ blobs: [(slot: UInt32, data: Data)]) -> Data {
  var b = Bytes(); b.be = true
  var offset = 12 + blobs.count * 8
  b.u32(0xfade_0cc0)
  b.u32(UInt32(offset + blobs.reduce(0) { $0 + $1.data.count }))
  b.u32(UInt32(blobs.count))
  for blob in blobs { b.u32(blob.slot); b.u32(UInt32(offset)); offset += blob.data.count }
  for blob in blobs { b.d += blob.data }
  return b.d
}

func sampleSignature(cms: Data = Data([1, 2, 3, 4])) -> Data {
  superBlob([
    (0, codeDirectory(identifier: "com.example.app", team: "ABCDE12345")),
    (2, simpleBlob(magic: 0xfade_0c01, payload: Data())),
    (5, simpleBlob(magic: 0xfade_7171, payload: Data(entitlementsXML.utf8))),
    (0x10000, simpleBlob(magic: 0xfade_0b01, payload: cms)),
  ])
}

func fat(_ slices: [(cpu: UInt32, sub: UInt32, data: Data)], fat64: Bool = false) -> Data {
  var b = Bytes(); b.be = true
  b.u32(fat64 ? 0xcafe_babf : 0xcafe_babe); b.u32(UInt32(slices.count))
  var offset = 0x4000
  var placed: [(Int, Data)] = []
  for s in slices {
    b.u32(s.cpu); b.u32(s.sub)
    if fat64 { b.u64(UInt64(offset)); b.u64(UInt64(s.data.count)); b.u32(14); b.u32(0) }
    else { b.u32(UInt32(offset)); b.u32(UInt32(s.data.count)); b.u32(14) }
    placed.append((offset, s.data))
    offset = (offset + s.data.count + 0x3fff) & ~0x3fff
  }
  for (off, d) in placed { b.pad(to: off); b.d += d }
  return b.d
}
