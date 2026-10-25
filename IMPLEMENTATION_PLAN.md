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
Packages/MachOInspector/       # OSS candidate: bounds-checked Mach-O/FAT/code-signature parser
Packages/SafeUnzip/            # OSS candidate: ZIP reading with slip/bomb/symlink protection
Packages/SARIFKit/             # OSS candidate: SARIF 2.1.0 Codable models
Packages/CycloneDXKit/         # OSS candidate: CycloneDX 1.6 Codable models
```

OSS split criterion: only generic, security-neutral or defensive utilities (parsers, safe extraction, report formats).
Kept private: scanning rules, secret patterns, FairPlay/ipatool integration, MASVS mapping.
Each package already has its own `Package.swift`, README and LICENSE so it can be moved to its own repository unchanged.

Pure Swift parsing means Linux and macOS have the **same** analysis coverage; no `otool`/`nm`/`codesign` dependency.
Cryptographic verification of the code signature (CMS) and provisioning profile is **not** performed on any platform and is reported as `not_tested`.

## 2. Phases

1. **MVP parity + hardening** — SafeUnzip, Info.plist/ATS plugin, CLI `scan/plugins/doctor/version`, JSON+HTML, exit codes (0 ok, 1 scan error, 2 threshold exceeded, 64 usage).
2. **Mach-O / entitlements** — PIE, stack canary / ARC imports from the real symbol table, W^X segments, RPATH, min OS, debug stabs, dangerous imports, entitlements from the code-signature blob, provisioning profile, distribution type.
3. **Secrets / SDK** — masked secret detection with confidence; skip FairPlay-encrypted byte ranges; framework inventory → CycloneDX; OSV lookup only with `--osv` and only for components with a known purl + high-confidence version.
4. **OWASP / reports** — MASVS v2 + MASTG (v2 `tests-beta` IDs) mapping per check, coverage matrix, SARIF 2.1.0.
5. **Automation** — Linux-only GitHub Actions (Swift 6.3 / 6.4 containers), swift-format lint, coverage, OSV-Scanner on `Package.resolved`, schema validation of generated reports, `--baseline` diff.

## 3. External tool facts (checked 2026-10-26)

* `DrWhax/ipatool` is a fork of `majd/ipatool` (MIT), 28 commits ahead / 1 behind; additions are FairPlay commands:
  `fairplay-doctor`, `fairplay-decrypt --input --model --output --report [--force]`, `fairplay-enroll`, and
  `download ... --fairplay-decrypt --fairplay-model --fairplay-output --fairplay-report`.
* Decryption requires a private, account-bound enrollment model and a specific `fairplayd` build; runs on macOS/Linux only;
  fails closed. The scanner only *invokes* it when the user passes `--fairplay-model`; it never implements decryption itself.
* Common flags: `--format json`, `--non-interactive`. `download -i/--app-id`, `-b/--bundle-identifier`, `-o/--output`, `--purchase`.
  `auth info` prints the account e-mail — the scanner only checks the exit status and discards output.

## 4. Status

Tracked in README "Implementation status". Anything not covered by a test is listed as unverified.
