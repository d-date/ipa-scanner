import Foundation
import MachOInspector

/// Binary protections and imported-API indicators, read from Mach-O structures only
/// (header flags, segments, load commands, symbol table, code signature).
public struct MachOPlugin: ScannerPlugin {
  public let id = "macho"
  public let summary =
    "Mach-O: PIE, stack canary, ARC, W^X segments, RPATH, encryption, debug symbols, min OS, imported APIs, code signature format"

  /// Embedded binaries analysed beyond the main executable; the rest is recorded as a limit.
  static let maxEmbeddedBinaries = 300

  public init() {}

  private enum Role { case main, embedded }

  public func scan(_ context: ScanContext) -> PluginResult {
    var findings: [Finding] = []
    var acc = CheckAccumulator()
    var encrypted: [String] = []

    if let mainPath = context.mainExecutablePath, BundleLayout.isFile(context, mainPath) {
      analyze(
        mainPath, role: .main, context: context, findings: &findings, acc: &acc,
        encrypted: &encrypted)
    } else {
      let reason =
        "main executable not found in the archive (CFBundleExecutable missing or invalid)"
      for c in Self.mainChecks {
        acc.record(c.name, method: c.method, masvs: c.masvs, mastg: c.mastg, .notTested, reason)
      }
    }

    var embedded: [String] = []
    for fw in BundleLayout.frameworks(context) where BundleLayout.isFile(context, fw.executablePath)
    {
      embedded.append(fw.executablePath)
    }
    embedded += BundleLayout.dylibs(context)
    for ext in BundleLayout.appExtensions(context)
    where BundleLayout.isFile(context, ext.executablePath) {
      embedded.append(ext.executablePath)
    }
    for path in embedded.prefix(Self.maxEmbeddedBinaries) {
      analyze(
        path, role: .embedded, context: context, findings: &findings, acc: &acc,
        encrypted: &encrypted)
    }
    if embedded.count > Self.maxEmbeddedBinaries {
      acc.record(
        "macho-embedded-binaries", method: "Mach-O header and load command analysis",
        masvs: ["MASVS-CODE"], .partial,
        "\(embedded.count - Self.maxEmbeddedBinaries) embedded binaries beyond the limit of \(Self.maxEmbeddedBinaries) were not analysed"
      )
    }

    if !encrypted.isEmpty {
      findings.append(
        Finding(
          id: "IOS-MACHO-009", title: "Binaries are FairPlay encrypted", severity: .info,
          confidence: .high, status: .informational, category: "binary-protections",
          masvs: ["MASVS-CODE"], mastg: [],
          location: encrypted.first,
          evidence: [
            "key": "cryptid",
            "binaries": .array(encrypted.prefix(50).map { .string($0) }),
            "count": .int(encrypted.count),
            "ran_without_decryption": .array(
              [
                "header flags", "load commands", "segment protections", "symbol table imports",
                "code signature",
              ]
              .map { .string($0) }),
            "needs_decryption": .array(
              ["string extraction inside __TEXT", "disassembly / code-level analysis"].map {
                .string($0)
              }),
          ],
          description:
            "The App Store build is FairPlay encrypted (cryptid != 0). Only the __TEXT crypt range is encrypted; load commands, symbol table and code signature stay readable, so header and import based checks ran. Code and string level analysis of the encrypted range did not.",
          remediation: "Scan a decrypted IPA to cover the encrypted range."))
      acc.record(
        "macho-code-level-analysis", method: "Static string/code analysis of the __TEXT segment",
        masvs: ["MASVS-CODE"], .notTested,
        "FairPlay encrypted binaries (\(encrypted.count)); decrypt the IPA to enable string and code-level analysis"
      )
    }

    return PluginResult(findings: findings, checks: acc.records(plugin: id))
  }

  // MARK: - Check catalogue

  private struct CheckInfo {
    var name: String
    var method: String
    var masvs: [String]
    var mastg: [String]
  }

  private static let mainChecks: [CheckInfo] = [
    .init(
      name: "macho-pie", method: "Mach-O header MH_PIE flag (MH_EXECUTE only)",
      masvs: ["MASVS-CODE"], mastg: ["MASTG-TEST-0228"]),
    .init(
      name: "macho-stack-canary", method: "Imported symbols ___stack_chk_fail / ___stack_chk_guard",
      masvs: ["MASVS-CODE"], mastg: ["MASTG-TEST-0229"]),
    .init(
      name: "macho-arc",
      method: "Imported symbols _objc_retain/_objc_release/_objc_autorelease*/_swift_release",
      masvs: ["MASVS-CODE"], mastg: ["MASTG-TEST-0230"]),
    .init(
      name: "macho-wx-segments", method: "Segment initprot/maxprot with both W and X",
      masvs: ["MASVS-RESILIENCE"], mastg: []),
    .init(
      name: "macho-stack-execution", method: "Mach-O header MH_ALLOW_STACK_EXECUTION flag",
      masvs: ["MASVS-CODE"], mastg: []),
    .init(name: "macho-rpath", method: "LC_RPATH entries", masvs: ["MASVS-RESILIENCE"], mastg: []),
    .init(
      name: "macho-debug-symbols", method: "Symbol table stab entries", masvs: ["MASVS-RESILIENCE"],
      mastg: ["MASTG-TEST-0219"]),
    .init(
      name: "macho-dangerous-imports",
      method: "Undefined external symbols matched against API groups",
      masvs: ["MASVS-CODE", "MASVS-CRYPTO"], mastg: ["MASTG-TEST-0211", "MASTG-TEST-0311"]),
    .init(
      name: "macho-code-signature-format", method: "CodeDirectory version and hash types",
      masvs: ["MASVS-RESILIENCE"], mastg: ["MASTG-TEST-0220"]),
    .init(
      name: "macho-linked-libraries", method: "Load commands (LC_LOAD_DYLIB and variants)",
      masvs: ["MASVS-NETWORK"], mastg: ["MASTG-TEST-0323", "MASTG-TEST-0345"]),
  ]

  private static func info(_ name: String) -> CheckInfo {
    mainChecks.first { $0.name == name }
      ?? CheckInfo(name: name, method: "", masvs: [], mastg: [])
  }

  // MARK: - Per binary

  private func analyze(
    _ path: String, role: Role, context: ScanContext, findings: inout [Finding],
    acc: inout CheckAccumulator, encrypted: inout [String]
  ) {
    let short = (path as NSString).lastPathComponent
    func rec(_ name: String, _ outcome: CheckRecord.Outcome, _ reason: String? = nil) {
      let c = Self.info(name)
      acc.record(name, method: c.method, masvs: c.masvs, mastg: c.mastg, outcome, reason)
    }
    let applicable = role == .main ? Self.mainChecks.map(\.name) : Self.embeddedChecks

    let file: MachOFile
    switch context.machO(at: path) {
    case .success(let f): file = f
    case .failure(let error):
      for name in applicable { rec(name, .notTested, "\(short): \(Self.describe(error))") }
      if role == .main, case MachOError.invalidMagic = error {
        findings.append(
          Finding(
            id: "IOS-MACHO-000", title: "Main executable is not a Mach-O file", severity: .low,
            confidence: .high, status: .potential, category: "binary-protections",
            masvs: ["MASVS-CODE"], location: path,
            evidence: ["key": "magic", "error": .string("\(error)")],
            description:
              "The file named by CFBundleExecutable does not start with a Mach-O or FAT magic number, so no binary protection could be assessed.",
            remediation:
              "Verify the IPA is complete and the executable was not replaced or corrupted."))
      }
      return
    }

    var hits = SliceFindings()
    var warnings: [String] = []
    let main = role == .main

    for slice in file.slices {
      let arch = slice.architecture
      warnings += slice.parseWarnings.map { "\(short) [\(arch)]: \($0)" }

      if slice.isEncrypted {
        if !encrypted.contains(path) { encrypted.append(path) }
        if slice.hasInvalidEncryptionRange {
          // First, so the reason survives the three-warning cut-off below.
          warnings.insert(
            "\(short) [\(arch)]: encryption record points outside the slice; encrypted extent unknown",
            at: 0)
        }
        let lcEnd = slice.loadCommands.map { $0.offset + UInt64($0.size) }.max() ?? 0
        if slice.encryptedFileRanges.contains(where: { $0.lowerBound - slice.fileOffset < lcEnd }) {
          warnings.append(
            "\(short) [\(arch)]: encrypted range overlaps load commands; header-based results unreliable"
          )
        }
      }

      // PIE: only meaningful for MH_EXECUTE.
      if slice.fileType == 2 {
        if !slice.isPIE {
          hits.add(
            Finding(
              id: "IOS-MACHO-001", title: "Executable is not position independent (no PIE)",
              severity: .medium, confidence: .high, status: .confirmed,
              category: "binary-protections",
              masvs: ["MASVS-CODE"], mastg: ["MASTG-TEST-0228"], location: path,
              evidence: [
                "key": "MH_PIE", "flags": .int(Int(slice.flags)), "file_type": "MH_EXECUTE",
              ],
              description:
                "The MH_PIE flag is not set, so the main image loads at a fixed address and ASLR does not randomise it.",
              impact: "Predictable addresses make memory corruption exploits (ROP) easier.",
              remediation: "Build with position independent executable enabled (Xcode default)."),
            arch: arch)
        }
        rec("macho-pie", .completed)
      } else {
        rec("macho-pie", .notApplicable, "\(short): file type \(slice.fileType) is not MH_EXECUTE")
      }

      if slice.allowsStackExecution {
        hits.add(
          Finding(
            id: "IOS-MACHO-004", title: "Executable stack allowed (MH_ALLOW_STACK_EXECUTION)",
            severity: .high, confidence: .high, status: .confirmed, category: "binary-protections",
            masvs: ["MASVS-CODE"], location: path,
            evidence: ["key": "MH_ALLOW_STACK_EXECUTION", "flags": .int(Int(slice.flags))],
            description: "The Mach-O header allows code to execute on the stack.",
            impact: "Stack buffer overflows can run injected shellcode.",
            remediation: "Remove the -allow_stack_execute linker flag."),
          arch: arch)
      }
      rec("macho-stack-execution", .completed)

      for seg in slice.segments {
        let initWX = seg.initialProtection & 6 == 6
        let maxWX = seg.maxProtection & 6 == 6
        guard initWX || maxWX else { continue }
        hits.add(
          Finding(
            id: initWX ? "IOS-MACHO-005" : "IOS-MACHO-006",
            title: initWX
              ? "Segment is mapped writable and executable"
              : "Segment may be remapped writable and executable",
            severity: initWX ? .high : .low, confidence: .high,
            status: initWX ? .confirmed : .potential, category: "binary-protections",
            masvs: ["MASVS-RESILIENCE"], location: path,
            evidence: [
              "key": .string(seg.name), "segment": .string(seg.name),
              "initprot": .int(Int(seg.initialProtection)), "maxprot": .int(Int(seg.maxProtection)),
            ],
            description: initWX
              ? "Segment \(seg.name) has initial protection with both write and execute."
              : "Segment \(seg.name) has a maximum protection with both write and execute, so it could be made W+X at runtime.",
            impact: "A writable and executable region defeats W^X and eases code injection.",
            remediation:
              "Remove custom segments or sections that need W+X; use MAP_JIT only where entitled."),
          arch: arch)
      }
      rec("macho-wx-segments", .completed)

      for rpath in slice.rpaths where Self.isRiskyRPath(rpath) {
        hits.add(
          Finding(
            id: "IOS-MACHO-007", title: "RPATH outside the app bundle", severity: .low,
            confidence: .medium, status: .potential, category: "binary-protections",
            masvs: ["MASVS-RESILIENCE"], location: path,
            evidence: ["key": .string(rpath), "rpath": .string(rpath)],
            description:
              "LC_RPATH \(rpath) is absolute or not relative to @executable_path/@loader_path, so dylibs may be searched for outside the signed bundle.",
            impact:
              "On a device where that location is writable, a planted dylib could be loaded (dylib hijacking).",
            remediation: "Use @executable_path/Frameworks or @loader_path relative RPATHs only."),
          arch: arch)
      }
      rec("macho-rpath", .completed)

      guard main else { continue }

      // Symbol-table based checks.
      if slice.symbols.isEmpty {
        let reason = "\(short) [\(arch)]: no symbol table, imports cannot be read"
        for n in [
          "macho-stack-canary", "macho-arc", "macho-dangerous-imports", "macho-debug-symbols",
        ] {
          rec(n, .notTested, reason)
        }
      } else {
        let imports = slice.importedSymbols
        let hasSwift =
          imports.contains { $0.hasPrefix("_swift_") || $0.hasPrefix("_$s") }
          || slice.linkedLibraries.contains { $0.path.contains("libswiftCore") }
        let hasObjC =
          imports.contains { $0.hasPrefix("_objc_") || $0.hasPrefix("_OBJC_CLASS_$_") }
          || slice.segments.contains { $0.sections.contains { $0.name.hasPrefix("__objc_") } }

        if !imports.contains("___stack_chk_fail") && !imports.contains("___stack_chk_guard") {
          hits.add(
            Finding(
              id: "IOS-MACHO-002", title: "Stack canary symbols not imported", severity: .low,
              confidence: hasSwift ? .low : .medium, status: .potential,
              category: "binary-protections", masvs: ["MASVS-CODE"], mastg: ["MASTG-TEST-0229"],
              location: path,
              evidence: ["key": "stack_chk", "swift_runtime_detected": .bool(hasSwift)],
              description: "Neither ___stack_chk_fail nor ___stack_chk_guard is imported."
                + (hasSwift
                  ? " Pure Swift code does not use stack canaries and has no unsafe buffers, so this is common and low signal for Swift apps."
                  : " C/ObjC code compiled with -fstack-protector imports them."),
              impact:
                "Without canaries, stack overflows in C/ObjC code are not detected before return.",
              remediation: "Enable -fstack-protector-strong for C/ObjC targets (Xcode default)."),
            arch: arch)
        }
        rec("macho-stack-canary", .completed)

        if hasObjC {
          let arcSymbols = imports.contains {
            $0.hasPrefix("_objc_retain") || $0.hasPrefix("_objc_release")
              || $0.hasPrefix("_objc_autorelease") || $0 == "_objc_storeStrong"
              || $0 == "_swift_release" || $0 == "_swift_retain"
          }
          if !arcSymbols {
            hits.add(
              Finding(
                id: "IOS-MACHO-003", title: "ARC runtime symbols not imported", severity: .low,
                confidence: .medium, status: .potential, category: "binary-protections",
                masvs: ["MASVS-CODE"], mastg: ["MASTG-TEST-0230"], location: path,
                evidence: ["key": "arc"],
                description:
                  "The binary uses the Objective-C runtime but imports no objc_retain/objc_release/objc_autorelease or swift_release, which suggests manual reference counting.",
                impact: "Manual retain/release raises the risk of use-after-free and leaks.",
                remediation: "Compile with -fobjc-arc."),
              arch: arch)
          }
          rec("macho-arc", .completed)
        } else {
          rec("macho-arc", .notApplicable, "\(short): no Objective-C runtime imports")
        }

        if slice.hasDebugSymbols {
          hits.add(
            Finding(
              id: "IOS-MACHO-008", title: "Debug symbols (stabs) present", severity: .low,
              confidence: .high, status: .confirmed, category: "resilience",
              masvs: ["MASVS-RESILIENCE"], mastg: ["MASTG-TEST-0219"], location: path,
              evidence: ["key": "stabs", "stab_count": .int(slice.debugStabs.count)],
              description: "The symbol table contains debugger (stab) entries.",
              impact: "Function and source names ease reverse engineering.",
              remediation:
                "Strip symbols in release builds (STRIP_STYLE, DEPLOYMENT_POSTPROCESSING)."),
            arch: arch)
        }
        rec("macho-debug-symbols", .completed)

        var cryptoCall = false
        for rule in MachOAPIRules.all {
          let matched = imports.intersection(rule.symbols).sorted()
          guard !matched.isEmpty else { continue }
          hits.add(
            Finding(
              id: rule.id, title: rule.title, severity: rule.severity,
              confidence: rule.confidence, status: rule.status, category: rule.category,
              masvs: rule.masvs, mastg: rule.mastg, location: path,
              evidence: ["key": .string(rule.id), "symbols": .array(matched.map { .string($0) })],
              description: rule.description, impact: rule.impact, remediation: rule.remediation),
            arch: arch)
        }
        if imports.contains("_CCCrypt") { cryptoCall = true }
        if cryptoCall {
          rec(
            "macho-dangerous-imports", .partial,
            "\(short): CCCrypt is imported; the algorithm/mode are call arguments and cannot be determined statically"
          )
        } else {
          rec("macho-dangerous-imports", .completed)
        }
      }

      // Libraries and OS version.
      let netLibs = slice.linkedLibraries.map(\.path).filter { p in
        let l = p.lowercased()
        return MachOAPIRules.networkLibraryFragments.contains { l.contains($0) }
      }
      if !netLibs.isEmpty {
        hits.add(
          Finding(
            id: "IOS-MACHO-102", title: "Networking / TLS libraries linked", severity: .info,
            confidence: .high, status: .informational, category: "network-security",
            masvs: ["MASVS-NETWORK"], mastg: ["MASTG-TEST-0323", "MASTG-TEST-0345"], location: path,
            evidence: [
              "key": "network_libraries", "libraries": .array(netLibs.map { .string($0) }),
            ],
            description:
              "The binary links low-level networking or bundled TLS libraries that bypass ATS defaults.",
            remediation:
              "Needs review: confirm TLS versions, certificate validation and cleartext use in these stacks."
          ),
          arch: arch)
      }
      rec("macho-linked-libraries", .completed)

      if let os = slice.minimumOS, os.platformName == "ios",
        let major = Int(os.minOS.split(separator: ".").first ?? ""), major < 15
      {
        hits.add(
          Finding(
            id: "IOS-MACHO-103", title: "Old minimum iOS version", severity: .low,
            confidence: .high, status: .informational, category: "platform-interaction",
            masvs: ["MASVS-CODE"], location: path,
            evidence: ["key": "min_os", "min_os": .string(os.minOS), "sdk": .string(os.sdk)],
            description:
              "Deployment target is iOS \(os.minOS). Older OS versions lack newer platform mitigations.",
            remediation: "Raise the deployment target where the user base allows."),
          arch: arch)
      }

      let sig = slice.codeSignature
      if let sig {
        let dirs = sig.codeDirectories
        let old = dirs.contains { $0.version < 0x20400 }
        let sha1Only = !dirs.isEmpty && dirs.allSatisfy { $0.hashType == 1 }
        if old || sha1Only {
          hits.add(
            Finding(
              id: "IOS-MACHO-101", title: "Outdated code signature format", severity: .low,
              confidence: .high, status: .confirmed, category: "resilience",
              masvs: ["MASVS-RESILIENCE"], mastg: ["MASTG-TEST-0220"], location: path,
              evidence: [
                "key": "codedirectory",
                "versions": .array(dirs.map { .string("0x" + String($0.version, radix: 16)) }),
                "hash_types": .array(dirs.map { .string($0.hashTypeName) }),
              ],
              description:
                "The CodeDirectory is older than 0x20400 or uses only SHA-1 page hashes.",
              impact:
                "SHA-1 page hashes are collision-prone and old formats lack newer integrity features.",
              remediation: "Re-sign with a current toolchain (SHA-256 CodeDirectory)."),
            arch: arch)
        }
        rec("macho-code-signature-format", .completed)
      } else {
        rec(
          "macho-code-signature-format", .notTested, "\(short) [\(arch)]: no code signature found")
      }
    }

    // One summary per main executable.
    if main {
      findings += hits.build()
      findings.append(Self.summary(path: path, file: file))
    } else {
      findings += hits.build()
    }
    for name in applicable {
      let reason = warnings.isEmpty ? nil : warnings.prefix(3).joined(separator: "; ")
      if let reason { rec(name, .partial, reason) }
    }
  }

  private static let embeddedChecks = [
    "macho-pie", "macho-wx-segments", "macho-stack-execution", "macho-rpath",
  ]

  private static func summary(path: String, file: MachOFile) -> Finding {
    let slices = file.slices
    let libs = Array(Set(slices.flatMap { $0.linkedLibraries.map(\.path) })).sorted()
    let first = slices.first
    return Finding(
      id: "IOS-MACHO-100", title: "Main executable summary", severity: .info, confidence: .high,
      status: .informational, category: "binary-protections", masvs: ["MASVS-CODE"], location: path,
      evidence: [
        "key": "summary",
        "architectures": .array(slices.map { .string($0.architecture) }),
        "fat": .bool(file.isFat),
        "encrypted": .bool(slices.contains { $0.isEncrypted }),
        "min_os": .string(first?.minimumOS?.minOS ?? "unknown"),
        "uuid": .string(first?.uuid ?? "unknown"),
        "has_code_signature": .bool(slices.allSatisfy { $0.codeSignature != nil }),
        "linked_libraries": .array(libs.prefix(200).map { .string($0) }),
        "linked_library_count": .int(libs.count),
      ],
      description: "Architectures, encryption state and linked libraries of the main executable.")
  }

  static func isRiskyRPath(_ p: String) -> Bool {
    if p.hasPrefix("@executable_path") || p.hasPrefix("@loader_path") { return false }
    // Sealed system locations are normal, e.g. /usr/lib/swift for the Swift runtime.
    if p.hasPrefix("/usr/lib/") || p.hasPrefix("/System/") { return false }
    return true
  }

  private static func describe(_ error: Error) -> String {
    switch error {
    case MachOError.invalidMagic: "not a Mach-O file"
    case let e as MachOError: "unparsable Mach-O (\(e))"
    default: "cannot read file (\(error))"
    }
  }
}
