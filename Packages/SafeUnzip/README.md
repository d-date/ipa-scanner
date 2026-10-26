# SafeUnzip

Safe reading and extraction of **untrusted** ZIP archives (for example iOS `.ipa` files), with its own ZIP parser (Foundation and the system zlib only).

## Installation

```swift
dependencies: [
  .package(url: "https://github.com/d-date/swift-safe-unzip.git", from: "0.1.0")
],
targets: [
  .target(name: "YourTarget", dependencies: [
    .product(name: "SafeUnzip", package: "swift-safe-unzip")
  ])
]
```

Platforms: macOS 13+ and Linux (Swift 6 toolchain). Foundation plus the system zlib; on Linux
install the headers first (`apt install zlib1g-dev`; macOS ships them).

## Usage

```swift
import Foundation
import SafeUnzip

let ipaURL = URL(fileURLWithPath: "/path/to/App.ipa")
let outputDirectory = URL(fileURLWithPath: "/tmp/app-extracted")  // must NOT exist; its parent must

let archive = try SafeArchive(url: ipaURL, limits: .default)  // validates the whole archive
let plist = try archive.read("Payload/App.app/Info.plist", maxBytes: 1 << 20)
try archive.extract(to: outputDirectory)
```

All failures are `SafeUnzipError` values (for example `.unsafePath`, `.crcMismatch`,
`.compressionRatioExceeded`). Tune `ExtractionLimits` (`maxEntries`, `maxTotalUncompressedBytes`,
`maxEntryBytes`, `maxCompressionRatio`, `maxPathLength`, `maxPathDepth`).

## Threat model

The archive is attacker-controlled. The library is meant to make reading and extracting it safe
for the host file system and memory.

Validated when the archive is opened (`SafeArchive.init`), so `read` and `extract` always agree:

- File structure: every offset and size is a `UInt64` checked with overflow-safe arithmetic against
  the file size before use. The end record is found in the last 65,557 bytes (comment length must
  fit exactly), the ZIP64 locator and record are required whenever a 0xFFFF/0xFFFFFFFF marker is
  present, multi-disk archives are rejected, the central directory must lie inside the file and
  before the end record, and the number of parsed entries must equal the declared count.
- Every entry's local header must match the central directory (name bytes, method, and CRC/sizes
  when no data descriptor is used). The data ranges of all entries must lie before the central
  directory and must not overlap, so compressed bytes cannot be counted for several entries.
- Paths: `..` components, absolute paths, empty components, backslashes, Windows drive prefixes,
  control characters, invalid UTF-8 (a leading BOM is kept, not stripped), over-long and over-deep
  paths, exact duplicates, and any Unicode default-ignorable code point (soft hyphen, ZWNJ/ZWJ and
  other zero-width or bidi controls, variation selectors, tag characters, U+FEFF, ...): HFS+/APFS
  ignore some of them, so `ab` and `a<U+200C>b` could name one file. This also rejects legitimate
  ZWNJ in, for example, Persian names.
- Namespace: every path and every implicit parent directory is folded with
  `precomposedStringWithCanonicalMapping.lowercased()`; collisions (`A/x` + `a/y`) and
  file-versus-directory conflicts (`A` + `a/b`) are rejected on ALL platforms, not only on
  case-insensitive file systems. Spellings that fold to the same key must also be byte-identical
  (`\u{E9}/x` + `e\u{301}/y` is rejected), since Swift `String` equality is canonical but the
  file system on Linux is byte-exact. Files, directories and implicit parents all count against
  `maxEntries`.
- Limits: entry count, per-entry and total declared size, compression ratio (entries above 1 MiB,
  computed from the validated, non-overlapping compressed ranges).
- Encrypted entries and methods other than stored (0) and deflate (8) are rejected
  (`.unsupported`). Symlink entries are listed in `skippedSymlinks` and never read or extracted.

Enforced while reading or extracting, on the ACTUAL bytes:

- Raw inflate (system zlib) over exactly the entry's compressed range. Output may not exceed the
  declared size, `maxBytes` or `maxEntryBytes`; the stream must reach its end marker, make
  progress on every step, consume the whole range and produce exactly the declared size
  (`.sizeMismatch`, `.malformed`). An unterminated stream fails instead of looping.
- CRC-32 is compared against the CENTRAL directory value (`.crcMismatch`); data descriptors are
  never trusted.

`extract(to:)`:

- The destination must NOT exist (`.destinationExists`; an empty directory is refused too) but
  its parent must. It is created with `mkdir` mode `0700` and opened with
  `O_DIRECTORY|O_NOFOLLOW`; every further operation is relative to directory descriptors
  (`mkdirat`, `openat` with `O_NOFOLLOW`, files with `O_CREAT|O_EXCL`, mode `0600`), so a parent
  replaced by a symlink during extraction cannot redirect writes.
- On failure the items this call created are removed (newest first, descriptor-relative
  `unlinkat`), then the destination. The `(dev, ino)` of everything created is recorded with
  `fstat`; before each `unlinkat` an `fstatat(..., AT_SYMLINK_NOFOLLOW)` must still report that
  identity, otherwise the item is left in place and listed in the thrown error's description.
  Foreign files in the destination are left alone. Rollback is best-effort under concurrent
  modification by the same user (a small window remains between the check and the `unlinkat`);
  the destination is created `0700`, so other users cannot interfere.
- The destination's own ancestors are chosen by the caller and trusted.
- The byte budget is checked on bytes actually written.

Thread safety: a `SafeArchive` is immutable. Reads use `pread` and independent zlib state, so
concurrent `read`/`extract` calls do not block each other.

Not defended / limitations:

- Entry names must be valid UTF-8 (legacy code pages are rejected); the Unicode path extra
  field is ignored.
- Archives whose names collide only by case or normalization are rejected everywhere, which
  rejects some archives that are valid on case-sensitive file systems.
- Archives with data before the first entry (self-extractors), a central-directory digital
  signature, or padding after a deflate stream are rejected.
- Permissions, ownership, timestamps and extended attributes from the archive are ignored.
- The archive file itself is trusted to stay unmodified while it is open; changes can only make
  reads fail (bounds, CRC and size checks still apply), not read out of bounds.
- Decompression correctness is that of the system zlib.

## ZipFixtures

A second product, `ZipFixtures`, builds archives for tests, including malicious ones
(`ZipFixture.zip` is a hand-rolled writer for stored and deflated entries, ZIP64 records,
data descriptors, local/central mismatches, custom end-record counts, overlapping offsets,
unterminated deflate streams and symlinks; `storedZip` and `deflatedZip` are shorthands). It is test support only and is not covered by semantic-versioning
guarantees.

## License

MIT
