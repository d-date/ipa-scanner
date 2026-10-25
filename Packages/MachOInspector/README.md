# MachOInspector

A small, pure-Swift, read-only parser for Mach-O and FAT (universal) binaries.
Foundation only; builds and tests on macOS and Linux.

## What it parses

- Thin Mach-O (32/64-bit, little/big-endian) and FAT32 / FAT64 containers
- Header fields and flags (PIE, stack/heap execution), architecture names
- Load commands, segments and sections, linked dylibs, rpaths, UUID
- Build version / minimum OS (`LC_BUILD_VERSION`, `LC_VERSION_MIN_*`)
- FairPlay encryption info and the absolute encrypted file ranges
- Symbol table (`nlist`), imported symbols, debug (stab) symbols
- Code signature structure: SuperBlob, CodeDirectory (team ID, hash type,
  flags), entitlements (XML and DER), requirements and CMS blob presence

```swift
let file = try MachOFile(data: try Data(contentsOf: url))
for slice in file.slices {
  print(slice.architecture, slice.isPIE, slice.isEncrypted)
}
```

## Safety guarantees

Input is treated as untrusted. Every read is bounds-checked against the
containing slice or command, malformed input throws `MachOError` (or adds an
entry to `parseWarnings` when the rest of the file is still usable), and
loops and allocations are capped (10,000 load commands, 64 FAT architectures,
10,000,000 symbols, bounded string reads). Nothing is ever executed.

## Non-goals

- No cryptographic verification of code signatures (no CMS/hash checking)
- No disassembly, no dyld info / chained fixups decoding

## License

MIT
