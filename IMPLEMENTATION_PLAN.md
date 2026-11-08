# IPA Scanner — Implementation Plan

## 0. Starting point (verified from code, 2026-10-26)

The predecessor is a single-file Python MVP (`ipa_scanner.py`, 218 lines, `tests/test_scanner.py`, 3 tests).
This repository re-implements it in Swift. The Python code is the behavioural reference, not a dependency.

| Area | Python MVP status (read from code) |
| --- | --- |
| ZIP safety | Rejects `..`, absolute, backslash paths and symlinks; declared-size limits only (lying headers not caught; `z.read` trusts headers). |
| Info.plist / ATS | Global ATS keys, `NSExceptionDomains` HTTP only; no interpretation of combinations (e.g. `NSAllowsArbitraryLoads` is ignored by iOS 10+ when `NSAllowsArbitraryLoadsInWebContent` is set). Non-dict `NSExceptionDomains` crashes (`.items()` on a list). |
| Mach-O | Encryption load command only, thin + FAT. Silently drops malformed slices. |
| Entitlements / signing | Not implemented (stub returns a limitation). |
| Secrets | Filename heuristics + PEM private-key header in text files; no masking, no confidence model. |
| SDK / SBOM | None. |
| Reports | JSON (ad-hoc schema) + minimal HTML; no SARIF / CycloneDX. |
| CLI | `--ipa` / `--app-id`, `--fail-on`, exit 0/1/2. `ipatool download` has no timeout / retry, and `--output` with `with_suffix` produces `X.decrypted.ipa` paths that collide. |
| Bugs found | `plistlib.loads` errors (`InvalidFileException`) are not caught → traceback; non-dict ATS sub-keys crash; `files` excludes oversized members so an oversized main executable is reported as "absent". |

## 1. Architecture (Swift)

```
Package.swift                 # private: ipa-scanner executable + IPAScannerCore
Sources/IPAScannerCore/        # models, ScanContext, pipeline, plugins, reports, acquisition
Sources/ipa-scanner/           # CLI (swift-argument-parser)
github.com/d-date/swift-macho-inspector   # public: bounds-checked Mach-O/FAT/code-signature parser
github.com/d-date/swift-safe-unzip        # public: hardened ZIP reader (own parser + system zlib)
github.com/d-date/swift-sarif             # public: SARIF 2.1.0 models
github.com/d-date/swift-cyclonedx         # public: CycloneDX 1.6 models
```

OSS split criterion: only generic, security-neutral or defensive utilities (parsers, safe extraction, report formats).
Kept private: scanning rules, secret patterns, FairPlay/ipatool integration, MASVS mapping.
The four libraries were published on 2026-10-26 as 0.1.0 after repeated Codex security review rounds (until no high or critical findings remained) (findings and fixes are in the private history before the `Packages/` removal).

Pure Swift parsing means Linux and macOS have the **same** analysis coverage; no `otool`/`nm`/`codesign` dependency.
Cryptographic verification of the code signature (CMS) and provisioning profile is **not** performed on any platform and is reported as `not_tested`.

## 2. Phases

1. **MVP parity + hardening** — SafeUnzip, Info.plist/ATS plugin, CLI `scan/plugins/doctor/version`, JSON+HTML, exit codes (0 ok, 1 scan error, 2 threshold exceeded, 64 usage).
2. **Mach-O / entitlements** — PIE, stack canary / ARC imports from the real symbol table, W^X segments, RPATH, min OS, debug stabs, dangerous imports, entitlements from the code-signature blob, provisioning profile, distribution type.
3. **Secrets / SDK** — masked secret detection with confidence; skip FairPlay-encrypted byte ranges; framework inventory → CycloneDX; OSV lookup only with `--osv` and only for components with a known purl + high-confidence version.
4. **OWASP / reports** — MASVS v2 + MASTG (v2 `tests-beta` IDs) mapping per check, coverage matrix, SARIF 2.1.0.
5. **Automation** — Linux-only GitHub Actions (Swift 6.3 / 6.4 containers), swift-format lint, coverage, OSV-Scanner on `Package.resolved`, schema validation of generated reports, `--baseline` diff.

## 3. External tool facts (checked 2026-10-26)

* 2026-11-08: `github.com/DrWhax/ipatool` now returns 404 (deleted or private). The official `majd/ipatool` 2.7.0 (Homebrew) has no `fairplay-decrypt`; the integration detects this and reports `fairplay: unsupported`.
* `DrWhax/ipatool` was a fork of `majd/ipatool` (MIT), 28 commits ahead / 1 behind; additions are FairPlay commands:
  `fairplay-doctor`, `fairplay-decrypt --input --model --output --report [--force]`, `fairplay-enroll`, and
  `download ... --fairplay-decrypt --fairplay-model --fairplay-output --fairplay-report`.
* Decryption requires a private, account-bound enrollment model and a specific `fairplayd` build; runs on macOS/Linux only;
  fails closed. The scanner only *invokes* it when the user passes `--fairplay-model`; it never implements decryption itself.
* Common flags: `--format json`, `--non-interactive`. `download -i/--app-id`, `-b/--bundle-identifier`, `-o/--output`, `--purchase`.
  `auth info` prints the account e-mail — the scanner only checks the exit status and discards output.

## 4. Status (2026-10-26)

All five phases have a first implementation. Verified:

* 95 scanner tests + 57 library-package tests pass on macOS (Swift 6.4.2) and Linux (`swift:6.3-noble`, `swift:6.4-noble`).
* Generated `report.json`, `report.sarif` and `sbom.cdx.json` validate against `schemas/report.schema.json`, the SchemaStore SARIF 2.1.0 schema and the official CycloneDX 1.6 schema. A negative control (bogus severity) is rejected.
* Real-binary check: an Xcode archive of a development-signed arm64 app (57 MB) was packaged as an IPA and scanned. PIE, rpaths, imports, `get-task-allow`, associated domains and cryptid were cross-checked against `otool`/`nm`/`codesign`. This found and fixed an `N_OPT` false positive in debug-symbol detection.

Not verified:

* No App Store (FairPlay-encrypted) IPA and no real `ipatool` download or decryption run. Acquisition is only tested against a fake ipatool script.
* OSV is only tested with an injected transport; the live API has not been called.
* The SDK purl table has not been checked against real SDK binaries.

Follow-ups: CMS signature verification, dyld chained-fixups import parsing, statically linked SDK detection,
a real App Store (FairPlay) acquisition run, SDK purl table validation against real SDKs.
