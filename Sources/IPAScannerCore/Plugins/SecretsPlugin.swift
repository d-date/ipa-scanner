import Foundation
import MachOInspector

/// Hardcoded credentials in text-like files, decoded plists and Mach-O strings.
/// Values are masked before they reach a finding; only a SHA-256 prefix identifies them.
public struct SecretsPlugin: ScannerPlugin {
  public let id = "secrets"
  public let summary =
    "Secrets: private keys, cloud/API tokens, JWTs, credential assignments in files and binary strings (masked)"

  static let maxFileBytes: UInt64 = 2 << 20
  static let maxFilesScanned = 3000
  static let maxFindings = 500
  /// Total Mach-O bytes whose strings are scanned.
  static let maxBinaryBytesScanned: UInt64 = 768 << 20
  static let minStringLength = 8
  static let chunkBytes = 1 << 20

  static let textExtensions: Set<String> = [
    "json", "plist", "strings", "txt", "xml", "js", "jsbundle", "html", "htm", "css", "config",
    "cfg", "conf", "ini", "yaml", "yml", "env", "properties", "pem", "key", "crt", "cer",
    "xcconfig",
    "mobileconfig", "toml", "md", "csv", "sh", "py", "rb", "swift", "m", "h", "entitlements",
  ]

  public init() {}

  private struct Hit {
    var rule: SecretRule
    var value: String
    var verdict: SecretVerdict
    var location: Int
  }

  private final class State {
    var findings: [Finding] = []
    var seen = Set<String>()
    var capped = false
  }

  public func scan(_ context: ScanContext) -> PluginResult {
    let state = State()
    var acc = CheckAccumulator()
    let fileMethod =
      "Regex rules over text-like files (<= 2 MiB) and decoded plists; values masked"
    let binMethod =
      "Printable strings (>= 8 chars) from Mach-O files outside FairPlay-encrypted ranges"

    // 1. Files.
    var scanned = 0
    var skippedLarge: [String] = []
    var unreadable: [String] = []
    var nameFindings: [Finding] = []
    var debugFiles: [String] = []
    var debugKeys: [(String, String)] = []

    let files = context.archive.entries.filter {
      $0.kind == .file && $0.path.hasPrefix(context.appRoot + "/")
    }.sorted { $0.path < $1.path }
    for entry in files {
      let name = (entry.path as NSString).lastPathComponent
      let lower = name.lowercased()
      let ext = (lower as NSString).pathExtension

      if let f = Self.sensitiveNameFinding(path: entry.path, lowerName: lower, ext: ext) {
        nameFindings.append(f)
      }
      if ext == "xcconfig" || lower == ".env" || lower.hasPrefix(".env.") || lower == "debug.plist"
      {
        debugFiles.append(entry.path)
      }

      let textLike = Self.textExtensions.contains(ext) || lower.hasPrefix(".env")
      guard textLike else { continue }
      if scanned >= Self.maxFilesScanned {
        acc.record(
          "secrets-files", method: fileMethod, masvs: ["MASVS-STORAGE", "MASVS-CRYPTO"],
          mastg: ["MASTG-TEST-0214"], .partial,
          "file limit \(Self.maxFilesScanned) reached; remaining files skipped")
        break
      }
      if entry.uncompressedSize > Self.maxFileBytes {
        skippedLarge.append(entry.path)
        continue
      }
      guard let data = try? context.read(entry.path, maxBytes: Self.maxFileBytes) else {
        unreadable.append(entry.path)
        continue
      }
      scanned += 1
      scanFile(entry.path, name: lower, data: data, state: state, debugKeys: &debugKeys)
    }
    let filePaths = ["MASVS-STORAGE", "MASVS-CRYPTO"]
    var fileReasons: [String] = []
    if !skippedLarge.isEmpty {
      fileReasons.append(
        "\(skippedLarge.count) file(s) over 2 MiB not scanned (e.g. \(skippedLarge.prefix(3).joined(separator: ", ")))"
      )
    }
    if !unreadable.isEmpty { fileReasons.append("\(unreadable.count) file(s) unreadable") }
    acc.record(
      "secrets-files", method: fileMethod, masvs: filePaths, mastg: ["MASTG-TEST-0214"],
      fileReasons.isEmpty ? .completed : .partial, fileReasons.joined(separator: "; "))

    // 2. Mach-O strings.
    var binaries: [String] = []
    if let main = context.mainExecutablePath, BundleLayout.isFile(context, main) {
      binaries.append(main)
    }
    binaries += BundleLayout.frameworks(context).map(\.executablePath).filter {
      BundleLayout.isFile(context, $0)
    }
    binaries += BundleLayout.dylibs(context)
    binaries += BundleLayout.appExtensions(context).map(\.executablePath).filter {
      BundleLayout.isFile(context, $0)
    }
    if context.mainExecutablePath.map({ BundleLayout.isFile(context, $0) }) != true {
      acc.record(
        "secrets-binaries", method: binMethod, masvs: filePaths, mastg: ["MASTG-TEST-0213"],
        .notTested, "main executable not found in the archive")
    }
    var budget = Self.maxBinaryBytesScanned
    for path in binaries {
      let short = (path as NSString).lastPathComponent
      let size = context.archive.entry(at: path)?.uncompressedSize ?? 0
      if size > budget {
        acc.record(
          "secrets-binaries", method: binMethod, masvs: filePaths, mastg: ["MASTG-TEST-0213"],
          .partial, "\(short): skipped, binary string scan budget exhausted")
        continue
      }
      let file: MachOFile
      switch context.machO(at: path) {
      case .success(let f): file = f
      case .failure(let e):
        acc.record(
          "secrets-binaries", method: binMethod, masvs: filePaths, mastg: ["MASTG-TEST-0213"],
          .notTested, "\(short): not a parsable Mach-O, encrypted ranges unknown (\(e))")
        continue
      }
      guard let data = try? context.read(path, maxBytes: context.maxBinaryBytes) else {
        acc.record(
          "secrets-binaries", method: binMethod, masvs: filePaths, mastg: ["MASTG-TEST-0213"],
          .notTested, "\(short): could not be read")
        continue
      }
      budget -= min(budget, UInt64(data.count))
      let excluded = file.slices.flatMap(\.encryptedFileRanges)
      scanBinary(path, data: data, excluded: excluded, state: state)
      let invalidRange = file.slices.contains(where: \.hasInvalidEncryptionRange)
      if excluded.isEmpty && !invalidRange {
        acc.record(
          "secrets-binaries", method: binMethod, masvs: filePaths, mastg: ["MASTG-TEST-0213"],
          .completed)
      } else {
        let bytes = excluded.reduce(UInt64(0)) { $0 + ($1.upperBound - $1.lowerBound) }
        var reason =
          "\(short): \(bytes) bytes FairPlay-encrypted (__TEXT incl. __cstring) not scanned; decrypt the IPA to cover them"
        if invalidRange {
          reason +=
            "; an encryption record points outside its slice, so the encrypted extent is unknown (the whole file was scanned)"
        }
        acc.record(
          "secrets-binaries", method: binMethod, masvs: filePaths, mastg: ["MASTG-TEST-0213"],
          .partial, reason)
      }
    }

    // 3. Name-based and debug-configuration indicators.
    var findings = nameFindings
    if !debugFiles.isEmpty || !debugKeys.isEmpty {
      findings.append(
        Finding(
          id: "IOS-SECRET-015", title: "Debug or staging configuration shipped", severity: .info,
          confidence: .medium, status: .informational, category: "secrets",
          masvs: ["MASVS-STORAGE"], mastg: ["MASTG-TEST-0214"],
          location: (debugFiles.first ?? debugKeys.first?.0),
          evidence: [
            "key": "debug-config",
            "files": .array(debugFiles.prefix(50).map { .string($0) }),
            "plist_keys": .array(debugKeys.prefix(50).map { .string("\($0.0): \($0.1)") }),
          ],
          description:
            "Build configuration files or plist keys that look like debug/staging endpoints are packaged.",
          remediation:
            "Needs review: release builds should not contain debug configuration or non-production endpoints."
        ))
    }
    acc.record(
      "secrets-filenames", method: "File name patterns (.p12, .pfx, .pem, .key, id_rsa, .env)",
      masvs: filePaths, mastg: ["MASTG-TEST-0214"], .completed)
    acc.record(
      "secrets-debug-config", method: "File names and plist key names", masvs: ["MASVS-STORAGE"],
      .completed)

    findings += state.findings
    if state.capped {
      acc.record(
        "secrets-files", method: fileMethod, masvs: filePaths, mastg: ["MASTG-TEST-0214"], .partial,
        "finding limit \(Self.maxFindings) reached; further matches dropped")
    }
    return PluginResult(findings: findings, checks: acc.records(plugin: id))
  }

  // MARK: - Names

  static func sensitiveNameFinding(path: String, lowerName n: String, ext: String) -> Finding? {
    let (sev, conf, what): (Severity, Confidence, String)
    switch true {
    case ext == "p12" || ext == "pfx":
      (sev, conf, what) = (.medium, .medium, "PKCS#12 keystore (private key + certificate)")
    case n == "id_rsa" || n == "id_dsa" || n == "id_ecdsa" || n == "id_ed25519":
      (sev, conf, what) = (.high, .medium, "SSH private key file name")
    case ext == "key":
      (sev, conf, what) = (.medium, .low, "file named like a key")
    case ext == "pem":
      (sev, conf, what) = (.low, .low, "PEM file (may be a CA bundle or public certificate)")
    case n == ".env" || n.hasPrefix(".env."):
      (sev, conf, what) = (.medium, .medium, "environment file")
    default:
      return nil
    }
    return Finding(
      id: "IOS-SECRET-014", title: "File that may contain private key material or secrets",
      severity: sev, confidence: conf, status: .potential, category: "secrets",
      masvs: ["MASVS-STORAGE", "MASVS-CRYPTO"], mastg: ["MASTG-TEST-0214"], location: path,
      evidence: [
        "key": .string(n), "match": .string(what),
        "basis": "file name only; content not inspected for this rule",
      ],
      description: "\(what) is packaged in the app. Identified by file name only.",
      impact: "Private keys and environment files can be extracted by anyone with the app.",
      remediation: "Needs review: remove private keys and secrets from the app package.")
  }

  // MARK: - Files

  private func scanFile(
    _ path: String, name: String, data: Data, state: State, debugKeys: inout [(String, String)]
  ) {
    let ext = (name as NSString).pathExtension
    var text: String
    var lineKeys: [String]?  // line index -> plist key path when the text was synthesized
    var source = "file"

    let isBinaryPlist = data.starts(with: Data("bplist".utf8))
    if ext == "plist" || ext == "strings" || ext == "entitlements" || ext == "mobileconfig"
      || isBinaryPlist,
      let obj = ScanContext.parsePlist(data)
    {
      var pairs: [(String, String)] = []
      Self.collectStrings(obj, path: "", into: &pairs)
      text = pairs.map { "\(Self.lastComponent($0.0)) = \"\($0.1)\"" }.joined(separator: "\n")
      lineKeys = pairs.map(\.0)
      source = "plist"
      for (k, v) in pairs {
        let l = k.lowercased()
        if (l.contains("staging") || l.contains("debug")) && v.hasPrefix("http") {
          debugKeys.append((path, k))
        }
      }
      if name == "googleservice-info.plist" {
        googleServiceFinding(
          path: path, apiKey: pairs.first { Self.lastComponent($0.0) == "API_KEY" }?.1, state: state
        )
      }
    } else if data.starts(with: Data([0xff, 0xfe])) || data.starts(with: Data([0xfe, 0xff])) {
      text = String(data: data, encoding: .utf16) ?? String(decoding: data, as: UTF8.self)
    } else {
      text = String(decoding: data, as: UTF8.self)
    }
    if name == "google-services.json" {
      let key = Self.firstMatch(of: "AIza[0-9A-Za-z_\\-]{35}", in: text)
      googleServiceFinding(path: path, apiKey: key, state: state)
    }

    let ns = NSString(string: text)
    var newlines: [Int]?
    for hit in matches(in: ns, inBinary: false) {
      var evidence: [String: JSONValue] = ["source": .string(source)]
      if let keys = lineKeys {
        let line = Self.lineIndex(ns, hit.location, &newlines)
        if line < keys.count { evidence["plist_key"] = .string(keys[line]) }
      } else {
        evidence["line"] = .int(Self.lineIndex(ns, hit.location, &newlines) + 1)
      }
      emit(hit, path: path, evidence: evidence, mastg: "MASTG-TEST-0214", state: state)
    }
  }

  private func googleServiceFinding(path: String, apiKey: String?, state: State) {
    var ev: [String: JSONValue] = ["rule": "google-services-file", "source": "file"]
    var key = "google-services"
    if let apiKey {
      ev["masked"] = .string(SecretMask.mask(apiKey))
      ev["fingerprint"] = .string(SecretMask.fingerprint(apiKey))
      ev["length"] = .int(apiKey.count)
      key += ":" + SecretMask.fingerprint(apiKey)
      state.seen.insert(path + "|" + apiKey)
    }
    ev["key"] = .string(key)
    guard state.findings.count < Self.maxFindings else {
      state.capped = true
      return
    }
    state.findings.append(
      Finding(
        id: "IOS-SECRET-005", title: "Firebase / Google client configuration file",
        severity: .info, confidence: .high, status: .informational, category: "secrets",
        masvs: ["MASVS-STORAGE", "MASVS-CRYPTO"], mastg: ["MASTG-TEST-0214"], location: path,
        evidence: ev,
        description:
          "Client configuration for Firebase/Google services. The API key identifies the project and is meant to ship in clients, but it must be restricted.",
        impact: "An unrestricted key lets others use the project's quota and enabled APIs.",
        remediation:
          "Restrict the API key to this app's bundle ID and required APIs; review Firebase security rules."
      ))
  }

  // MARK: - Binaries

  private func scanBinary(_ path: String, data: Data, excluded: [Range<UInt64>], state: State) {
    let sorted = excluded.sorted { $0.lowerBound < $1.lowerBound }
    var regions: [Range<Int>] = []
    var cursor = 0
    for r in sorted {
      let lo = Int(min(r.lowerBound, UInt64(data.count)))
      let hi = Int(min(r.upperBound, UInt64(data.count)))
      if lo > cursor { regions.append(cursor..<lo) }
      cursor = max(cursor, hi)
    }
    if cursor < data.count { regions.append(cursor..<data.count) }

    data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
      let runs = Self.printableRuns(raw, regions: regions)
      guard !runs.isEmpty else { return }
      let hitsByRule = Self.anchorIndex.runsContainingAnchors(raw, runs: runs)
      for (r, rule) in SecretRules.all.enumerated() where !hitsByRule[r].isEmpty {
        scanRuns(
          Self.withContext(hitsByRule[r], runs: runs), of: runs, raw: raw, rule: rule, path: path,
          state: state)
      }
    }
  }

  private static let anchorIndex = AnchorIndex(SecretRules.all)

  /// All rule anchors keyed by first byte, so one pass over the strings finds every rule's
  /// candidate runs (instead of one memmem pass per anchor over the whole binary).
  private struct AnchorIndex {
    struct Anchor {
      var bytes: [UInt8]
      var ignoreCase: Bool
      var rule: Int
    }
    var anchors: [Anchor] = []
    var byFirstByte = [[Int]](repeating: [], count: 256)
    var ruleCount: Int

    init(_ rules: [SecretRule]) {
      ruleCount = rules.count
      for (r, rule) in rules.enumerated() {
        for a in rule.anchors {
          let bytes = Array((rule.anchorsIgnoreCase ? a.lowercased() : a).utf8)
          guard let first = bytes.first else { continue }
          anchors.append(Anchor(bytes: bytes, ignoreCase: rule.anchorsIgnoreCase, rule: r))
          byFirstByte[Int(first)].append(anchors.count - 1)
          if rule.anchorsIgnoreCase, first >= 0x61, first <= 0x7a {
            byFirstByte[Int(first & ~0x20)].append(anchors.count - 1)
          }
        }
      }
    }

    /// Per rule, the indices of runs containing at least one of its anchors.
    func runsContainingAnchors(_ raw: UnsafeRawBufferPointer, runs: [Range<Int>]) -> [Set<Int>] {
      var hits = [Set<Int>](repeating: [], count: ruleCount)
      for (index, run) in runs.enumerated() {
        var i = run.lowerBound
        while i < run.upperBound {
          for a in byFirstByte[Int(raw[i])] where !hits[anchors[a].rule].contains(index) {
            let anchor = anchors[a]
            guard i + anchor.bytes.count <= run.upperBound else { continue }
            var k = 1
            while k < anchor.bytes.count {
              var b = raw[i + k]
              if anchor.ignoreCase, b >= 0x41, b <= 0x5a { b |= 0x20 }
              if b != anchor.bytes[k] { break }
              k += 1
            }
            if k == anchor.bytes.count { hits[anchor.rule].insert(index) }
          }
          i += 1
        }
      }
      return hits
    }
  }

  /// Printable ASCII runs (>= minStringLength) in the given regions, split at 64 KiB.
  private static func printableRuns(_ raw: UnsafeRawBufferPointer, regions: [Range<Int>])
    -> [Range<Int>]
  {
    var runs: [Range<Int>] = []
    for region in regions {
      var runStart = -1
      var i = region.lowerBound
      while i <= region.upperBound {
        let printable: Bool
        if i < region.upperBound {
          let b = raw[i]
          printable = (b >= 0x20 && b < 0x7f) || b == 0x0a || b == 0x0d || b == 0x09
        } else {
          printable = false
        }
        if printable {
          if runStart < 0 { runStart = i }
          if i - runStart >= 65536 {  // split pathological runs
            runs.append(runStart..<i + 1)
            runStart = -1
          }
        } else if runStart >= 0 {
          if i - runStart >= minStringLength { runs.append(runStart..<i) }
          runStart = -1
        }
        i += 1
      }
    }
    return runs
  }

  /// Adds neighbouring runs within 256 bytes so context-sensitive validators (e.g. the AWS key
  /// pairing, which looks ~200 bytes around a match) see the same surroundings as before.
  private static func withContext(_ hits: Set<Int>, runs: [Range<Int>]) -> [Int] {
    var out = Set<Int>()
    for h in hits {
      out.insert(h)
      var i = h - 1
      while i >= 0 && runs[h].lowerBound - runs[i].upperBound <= 256 {
        out.insert(i)
        i -= 1
      }
      i = h + 1
      while i < runs.count && runs[i].lowerBound - runs[h].upperBound <= 256 {
        out.insert(i)
        i += 1
      }
    }
    return out.sorted()
  }

  /// Runs `rule` over the selected runs, joined with a 0x01 separator (never matched by any rule).
  private func scanRuns(
    _ indices: [Int], of runs: [Range<Int>], raw: UnsafeRawBufferPointer, rule: SecretRule,
    path: String, state: State
  ) {
    var buffer: [UInt8] = []
    var starts: [(buf: Int, file: Int)] = []
    func flush() {
      guard !buffer.isEmpty else { return }
      let ns = NSString(string: String(decoding: buffer, as: UTF8.self))
      for hit in matches(in: ns, inBinary: true, rules: [rule]) {
        var lo = 0
        var hi = starts.count - 1
        while lo < hi {
          let mid = (lo + hi + 1) / 2
          if starts[mid].buf <= hit.location { lo = mid } else { hi = mid - 1 }
        }
        let offset = starts.isEmpty ? 0 : starts[lo].file + (hit.location - starts[lo].buf)
        emit(
          hit, path: path, evidence: ["source": "binary", "offset": .int(offset)],
          mastg: "MASTG-TEST-0213", state: state)
      }
      buffer.removeAll(keepingCapacity: true)
      starts.removeAll(keepingCapacity: true)
    }
    for i in indices {
      let run = runs[i]
      starts.append((buffer.count, run.lowerBound))
      buffer.append(contentsOf: raw[run])
      buffer.append(0x01)
      if buffer.count >= Self.chunkBytes { flush() }
    }
    flush()
  }

  // MARK: - Matching

  private func matches(
    in ns: NSString, inBinary: Bool, rules: [SecretRule] = SecretRules.all
  ) -> [Hit] {
    var out: [Hit] = []
    let full = NSRange(location: 0, length: ns.length)
    for rule in rules {
      let options: NSString.CompareOptions = rule.anchorsIgnoreCase ? [.caseInsensitive] : []
      guard
        rule.anchors.contains(where: { ns.range(of: $0, options: options).location != NSNotFound })
      else { continue }
      for m in rule.regex.matches(in: ns as String, range: full) {
        let range = rule.group < m.numberOfRanges ? m.range(at: rule.group) : m.range
        guard range.location != NSNotFound else { continue }
        var value = ns.substring(with: range)
        let candidate = SecretCandidate(value: value, text: ns, range: m.range, inBinary: inBinary)
        var verdict = SecretVerdict()
        if let validate = rule.validate {
          guard let v = validate(candidate) else { continue }
          verdict = v
        }
        if let replaced = verdict.value { value = replaced }
        out.append(Hit(rule: rule, value: value, verdict: verdict, location: m.range.location))
      }
    }
    return out
  }

  private func emit(
    _ hit: Hit, path: String, evidence: [String: JSONValue], mastg: String, state: State
  ) {
    let dedupe = path + "|" + hit.value
    guard state.seen.insert(dedupe).inserted else { return }
    guard state.findings.count < Self.maxFindings else {
      state.capped = true
      return
    }
    let rule = hit.rule
    let fp = SecretMask.fingerprint(hit.value)
    var ev = evidence
    ev["rule"] = .string(rule.name)
    ev["key"] = .string("\(rule.name):\(fp)")
    ev["fingerprint"] = .string(fp)
    ev["length"] = .int(hit.value.count)
    ev["masked"] = .string(rule.credential ? SecretMask.mask(hit.value) : hit.value)
    for (k, v) in hit.verdict.extra { ev[k] = v }
    state.findings.append(
      Finding(
        id: rule.findingID, title: rule.title,
        severity: hit.verdict.severity ?? rule.severity,
        confidence: hit.verdict.confidence ?? rule.confidence,
        status: hit.verdict.status ?? rule.status, category: "secrets", masvs: rule.masvs,
        mastg: [mastg], location: path, evidence: ev, description: rule.description,
        impact: rule.impact, remediation: rule.remediation))
  }

  // MARK: - Helpers

  static func lastComponent(_ keyPath: String) -> String {
    keyPath.split(separator: "/").last.map(String.init) ?? keyPath
  }

  /// Flattens plist strings; the key path uses "/" and array indices.
  static func collectStrings(
    _ obj: Any, path: String, into out: inout [(String, String)], depth: Int = 0
  ) {
    guard depth < 12, out.count < 20_000 else { return }
    if let s = obj as? String {
      let clean = s.replacingOccurrences(of: "\n", with: " ")
      out.append((path, clean))
    } else if let d = obj as? [String: Any] {
      for k in d.keys.sorted() {
        if let v = d[k] {
          collectStrings(v, path: path.isEmpty ? k : path + "/" + k, into: &out, depth: depth + 1)
        }
      }
    } else if let a = obj as? [Any] {
      for (i, v) in a.enumerated() {
        collectStrings(v, path: path + "/[\(i)]", into: &out, depth: depth + 1)
      }
    }
  }

  static func firstMatch(of pattern: String, in text: String) -> String? {
    guard let rx = try? NSRegularExpression(pattern: pattern) else { return nil }
    let ns = NSString(string: text)
    guard let m = rx.firstMatch(in: text, range: NSRange(location: 0, length: ns.length)) else {
      return nil
    }
    return ns.substring(with: m.range)
  }

  /// Zero-based line index of a UTF-16 offset; newline offsets are computed once per text.
  static func lineIndex(_ ns: NSString, _ loc: Int, _ cache: inout [Int]?) -> Int {
    if cache == nil {
      var nl: [Int] = []
      for i in 0..<ns.length where ns.character(at: i) == 0x0a { nl.append(i) }
      cache = nl
    }
    guard let nl = cache else { return 0 }
    var lo = 0
    var hi = nl.count
    while lo < hi {
      let mid = (lo + hi) / 2
      if nl[mid] < loc { lo = mid + 1 } else { hi = mid }
    }
    return lo
  }
}
