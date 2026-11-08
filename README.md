# ipa-scanner

Static security scanner for iOS IPA packages, written in Swift. It runs on Linux and macOS with identical coverage, because all parsing (ZIP, plist, Mach-O, code signature) is done in pure Swift with no `otool`/`nm`/`codesign` dependency.

Only assess apps you own or are authorized to test, and make sure IPA acquisition complies with the applicable agreements and law.

## Usage

```sh
swift build -c release
BIN=.build/release/ipa-scanner

$BIN scan --ipa App.ipa                                   # json + html into ./reports
$BIN scan --ipa App.ipa --format json,html,sarif,cyclonedx
$BIN scan --ipa App.ipa --fail-on high                     # CI gate
$BIN scan --ipa App.ipa --baseline old/report.json         # only new findings gate
$BIN scan --bundle-id com.example.app --output ./reports   # download via ipatool
$BIN scan --app-id 333903271 --fairplay-model ~/private/fairplay-enrollment.bin
$BIN scan --ipa App.ipa --osv                              # OSV lookup for identified SDKs (network)
$BIN plugins list
$BIN doctor [--json]
$BIN version [--json]
```

Outputs: `report.json` (schema: [`schemas/report.schema.json`](schemas/report.schema.json)), `report.html`, `report.sarif` (SARIF 2.1.0), `sbom.cdx.json` (CycloneDX 1.6). Report files are written with mode 0600 into a 0700 directory.

Exit codes: `0` scan ok and nothing at/above `--fail-on`; `1` scan or acquisition error; `2` confirmed/potential findings at/above `--fail-on` (new ones only with `--baseline`); `64` usage error.

## App Store acquisition (ipatool)

`--bundle-id` / `--app-id` call [`ipatool`](https://github.com/majd/ipatool) (`brew install ipatool`). Authenticate once with `ipatool auth login`; ipa-scanner never handles Apple ID credentials and discards the output of `ipatool auth info`. Downloads are retried (3 attempts, exponential backoff, 30 min timeout), go to `<output>/acquired/` (0700), and the IPA SHA-256, ipatool version, App ID and attempt count are recorded in the report.

### FairPlay

App Store binaries are FairPlay-encrypted. Encryption covers only the `__TEXT` crypt range, so the following still work on encrypted binaries: load commands, PIE/W^X flags, linked libraries, rpaths, symbol imports, code signature and entitlements, Info.plist, and resources. String-level secret scanning of the encrypted range does not work and is reported as `partial`.

With `--fairplay-model`, ipa-scanner runs `ipatool fairplay-decrypt`, a command that only the DrWhax fork of ipatool provided. As of 2026-11-08 that fork (`github.com/DrWhax/ipatool`) returns 404, and the official ipatool has no decryption, so in practice decryption is unavailable and scans of App Store downloads run on the encrypted binary (`fairplay: unsupported`). That command needs a private, account-bound enrollment model and a specific `fairplayd` build on a supported host; see the ipatool README. If decryption is unsupported or fails, the scan continues on the encrypted IPA and the report records `fairplay: failed|unsupported` with a reason. ipa-scanner has no decryption code of its own.

## What is checked

| Plugin | Checks | MASVS |
| --- | --- | --- |
| `info-plist` | ATS interpreted with iOS 10+ precedence (e.g. `NSAllowsArbitraryLoads` is ignored when `…InWebContent`/`…ForMedia`/`NSAllowsLocalNetworking` is present), exception domains (HTTP, subdomains, TLS minimum, forward secrecy, third-party variants), pinning, URL schemes, document types, file sharing, local network, privacy purpose strings | NETWORK, PLATFORM, STORAGE, PRIVACY |
| `macho` | Architectures, FAT, FairPlay status, PIE, stack canary / ARC (from the real symbol table), executable stack, W^X segments, RPATH, minimum OS, debug stabs, dangerous/weak-crypto/WebView/pasteboard/logging/anti-debug imports, code signature format; embedded frameworks and extensions | CODE, CRYPTO, PLATFORM, RESILIENCE |
| `signing` | Code signature blobs, entitlements (`get-task-allow`, keychain groups, app groups, associated domains, aps-environment, iCloud, private/sensitive entitlements), provisioning profile, profile vs binary entitlements, distribution type inference | RESILIENCE, PRIVACY, PLATFORM |
| `secrets` | PEM keys, AWS, GCP service accounts, Stripe, GitHub, Slack, JWT, credential assignments (entropy + placeholder filters), sensitive file names, debug config. Values are masked, and a SHA-256 prefix is kept as a fingerprint. Public client keys (Google API key, Firebase config) are informational | STORAGE, CRYPTO |
| `frameworks` | SDK inventory (bundle ID, version + confidence, executable SHA-256, team ID, license files), CycloneDX SBOM, optional OSV matching | CODE |

Every finding has `severity` and `confidence` (independent of each other), a `status` (`confirmed`, `potential`, `informational`, `not_tested`, `not_applicable`), MASVS/MASTG IDs, evidence, impact and remediation. Every check records its method, outcome (`completed`, `partial`, `not_tested`, `not_applicable`, `failed`) and reason. `mastg_coverage` maps all MASTG v2 iOS tests (generated from OWASP/mastg by `scripts/generate-mastg-catalog.sh`) to `tested`, `partially_tested`, `not_tested`, `requires_dynamic_analysis` or `not_implemented`. **There is no "pass" state: untested never means safe.**

## Not done (by design or not yet)

- No cryptographic verification of the code signature CMS or the provisioning profile, on any platform (`not_tested`).
- No disassembly or reachability analysis: API findings prove linkage, not use. No dyld chained-fixups parsing.
- Statically linked SDKs (SwiftPM/CocoaPods static libraries) are not separate components. SDK→purl mapping is a small hand-written table, so OSV matching covers only those SDKs, and only when the version confidence is high.
- No runtime or dynamic testing, traffic interception or backend testing. Dynamic MASTG tests are listed as `requires_dynamic_analysis`.
- Scanning is single-threaded; a 57 MB IPA takes about 1.5 s (release build, Apple Silicon).

## Untrusted-input hardening

ZIP slip, absolute and backslash paths, NUL bytes, duplicate paths (plus case/Unicode-normalization collisions when extracting to disk), and symlink entries (never followed or created) are rejected or neutralized. ZIP bombs are stopped by entry count, total and per-entry size, and compression-ratio limits, plus streaming enforcement of actual bytes, which defeats lying headers, a CRC check, and a cumulative read budget. The Mach-O parser bounds-checks every read and caps load commands, FAT slices, symbols, symbol-name bytes and signature blobs, and it ignores duplicate LC_SYMTAB and LC_CODE_SIGNATURE. External commands run without a shell, with `--flag=value` arguments and timeouts, and their output is redacted. The analysed binaries are never executed.

## Repository layout

```
Sources/IPAScannerCore/     models, pipeline, plugins, reports, ipatool acquisition
Sources/ipa-scanner/        CLI
```

The generic parsers are published as separate MIT-licensed packages and consumed via SwiftPM.
Scanning rules, secret patterns and acquisition logic stay in this private repository.

| Package | Purpose |
| --- | --- |
| [swift-macho-inspector](https://github.com/d-date/swift-macho-inspector) | Mach-O / FAT / code-signature parser (+ `MachOFixtures` for tests) |
| [swift-safe-unzip](https://github.com/d-date/swift-safe-unzip) | Hardened ZIP reader and extractor on system zlib (+ `ZipFixtures` for tests) |
| [swift-sarif](https://github.com/d-date/swift-sarif) | SARIF 2.1.0 models with strict decoding |
| [swift-cyclonedx](https://github.com/d-date/swift-cyclonedx) | CycloneDX 1.6 models with strict decoding |

On Linux, building requires the zlib headers (`zlib1g-dev`; the `swift:*` Docker images include them).

## Development

```sh
swift test                                                   # scanner (macOS or Linux)
swift format lint --strict -r Package.swift Sources Tests
IPA_SCANNER_SAMPLE_OUT=/tmp/sample swift test --filter Sample && scripts/validate-reports.sh /tmp/sample
```

CI (`.github/workflows/ci.yml`, Linux only) runs lint, tests on Swift 6.3 and 6.4 containers, a coverage summary, official-schema validation of generated SARIF/CycloneDX/JSON reports, and OSV-Scanner on `Package.resolved`.
