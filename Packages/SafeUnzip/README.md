# SafeUnzip

Safe reading of **untrusted** ZIP archives (for example iOS `.ipa` files), built on [ZIPFoundation](https://github.com/weichsel/ZIPFoundation). macOS 13+ and Linux; Foundation only.

The whole central directory is validated when the archive is opened. Opening throws on path traversal (`..`, absolute paths, backslashes, drive prefixes, control characters), duplicate paths, too many entries, oversized entries, oversized totals and suspicious compression ratios. Symlink entries are never followed or materialized; they are listed in `skippedSymlinks`.

```swift
import SafeUnzip

let archive = try SafeArchive(url: ipaURL, limits: .default)
let plist = try archive.read("Payload/App.app/Info.plist", maxBytes: 1 << 20)
try archive.extract(to: outputDirectory)  // must not exist or be empty
```

`read` and `extract` stream the data and stop as soon as the actual byte count exceeds the declared size or a limit, so a lying header cannot cause unbounded output. CRC32 is verified. `extract` creates directories with `0700` and files with `0600`, rejects case-insensitive collisions and any path that passes through a symlink.

Tune `ExtractionLimits` (`maxEntries`, `maxTotalUncompressedBytes`, `maxEntryBytes`, `maxCompressionRatio`, `maxPathLength`, `maxPathDepth`).

## ZipFixtures

A second product, `ZipFixtures`, builds archives for tests, including malicious ones (`ZipFixture.storedZip` writes any path string and can lie about sizes; `ZipFixture.deflatedZip` compresses through ZIPFoundation).

Limitations: ZIP64 archives are accepted only as far as ZIPFoundation supports them; encrypted entries are not supported.

## License

MIT
