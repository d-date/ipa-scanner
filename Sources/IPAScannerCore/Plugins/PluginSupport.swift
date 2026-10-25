import Foundation
import MachOInspector

/// Masks a secret for reports: keeps at most 4 leading and 4 trailing characters, and only for
/// values of 16+ characters. The raw value must never be stored anywhere else.
enum SecretMask {
  static func mask(_ value: String) -> String {
    let chars = Array(value)
    let n = chars.count
    if n >= 16 {
      return String(chars.prefix(4)) + String(repeating: "*", count: n - 8)
        + String(chars.suffix(4)) + " (len \(n))"
    }
    return String(repeating: "*", count: n) + " (len \(n))"
  }

  /// First 12 hex chars of SHA-256; stable across runs so baselines can match the same secret.
  static func fingerprint(_ value: String) -> String {
    String(ScanContext.sha256(Data(value.utf8)).prefix(12))
  }
}

/// Folds many per-file outcomes into one `CheckRecord` per check.
struct CheckAccumulator {
  private struct Entry {
    var method: String
    var masvs: [String]
    var mastg: [String]
    var outcomes: [(CheckRecord.Outcome, String?)] = []
  }
  private var order: [String] = []
  private var entries: [String: Entry] = [:]

  mutating func record(
    _ check: String, method: String, masvs: [String] = [], mastg: [String] = [],
    _ outcome: CheckRecord.Outcome, _ reason: String? = nil
  ) {
    if entries[check] == nil {
      order.append(check)
      entries[check] = Entry(method: method, masvs: masvs, mastg: mastg)
    }
    entries[check]?.outcomes.append((outcome, reason))
  }

  func records(plugin: String) -> [CheckRecord] {
    order.compactMap { name in
      guard let e = entries[name] else { return nil }
      let kinds = Set(e.outcomes.map(\.0))
      let outcome: CheckRecord.Outcome
      if kinds.count == 1, let only = kinds.first {
        outcome = only
      } else if kinds.subtracting([.notApplicable]) == [.completed] {
        outcome = .completed
      } else if kinds.subtracting([.notApplicable, .notTested]).isEmpty {
        outcome = .notTested
      } else {
        outcome = .partial
      }
      var reasons: [String] = []
      for case (let o, let r?) in e.outcomes where o != .completed && !reasons.contains(r) {
        reasons.append(r)
      }
      let shown = reasons.prefix(5).joined(separator: "; ")
      let reason =
        reasons.isEmpty ? nil : shown + (reasons.count > 5 ? " (+\(reasons.count - 5) more)" : "")
      return CheckRecord(
        plugin: plugin, check: name, method: e.method, outcome: outcome, reason: reason,
        masvs: e.masvs, mastg: e.mastg)
    }
  }
}

/// Merges identical findings that were raised for several slices of one binary.
struct SliceFindings {
  private var order: [String] = []
  private var map: [String: (Finding, [String])] = [:]

  mutating func add(_ f: Finding, arch: String) {
    let key = f.id + "|" + (f.evidence["key"].map { "\($0)" } ?? "")
    if map[key] == nil { order.append(key) }
    var archs = map[key]?.1 ?? []
    if !archs.contains(arch) { archs.append(arch) }
    map[key] = (f, archs)
  }

  func build() -> [Finding] {
    order.compactMap { key in
      guard let (base, archs) = map[key] else { return nil }
      var f = base
      f.evidence["architectures"] = .array(archs.map { .string($0) })
      return f
    }
  }
}

/// Embedded code in the app bundle that the Mach-O and framework plugins both look at.
enum BundleLayout {
  struct Bundle {
    /// e.g. `Payload/App.app/Frameworks/Foo.framework`
    var path: String
    /// Directory name without suffix.
    var name: String
    var executablePath: String
  }

  static func isFile(_ context: ScanContext, _ path: String) -> Bool {
    context.archive.entry(at: path)?.kind == .file
  }

  private static func bundles(_ context: ScanContext, dir: String, suffix: String) -> [Bundle] {
    let prefix = "\(context.appRoot)/\(dir)/"
    var names = Set<String>()
    for entry in context.archive.entries where entry.path.hasPrefix(prefix) {
      let first = entry.path.dropFirst(prefix.count).split(separator: "/", maxSplits: 1)
        .first.map(String.init)
      if let first, first.hasSuffix(suffix), first.count > suffix.count { names.insert(first) }
    }
    return names.sorted().map { dirName in
      let path = prefix + dirName
      let name = String(dirName.dropLast(suffix.count))
      var exe = name
      if let plist = context.plist(at: path + "/Info.plist"),
        let declared = plist["CFBundleExecutable"] as? String, !declared.isEmpty,
        !declared.contains("/"), declared != ".."
      {
        exe = declared
      }
      return Bundle(path: path, name: name, executablePath: path + "/" + exe)
    }
  }

  static func frameworks(_ context: ScanContext) -> [Bundle] {
    bundles(context, dir: "Frameworks", suffix: ".framework")
  }

  static func appExtensions(_ context: ScanContext) -> [Bundle] {
    bundles(context, dir: "PlugIns", suffix: ".appex")
  }

  /// Top-level `Frameworks/*.dylib` files.
  static func dylibs(_ context: ScanContext) -> [String] {
    let prefix = "\(context.appRoot)/Frameworks/"
    return context.archive.entries.filter {
      $0.kind == .file && $0.path.hasPrefix(prefix) && $0.path.hasSuffix(".dylib")
        && !$0.path.dropFirst(prefix.count).contains("/")
    }.map(\.path).sorted()
  }
}

extension Finding {
  /// Short, stable evidence key for baseline comparison.
  func keyed(_ key: String) -> Finding {
    var f = self
    f.evidence["key"] = .string(key)
    return f
  }
}
