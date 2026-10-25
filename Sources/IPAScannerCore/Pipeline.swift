import Foundation
import SafeUnzip

public struct Scanner: Sendable {
  public var plugins: [any ScannerPlugin]

  public init(plugins: [any ScannerPlugin] = Scanner.defaultPlugins) {
    self.plugins = plugins
  }

  public static let defaultPlugins: [any ScannerPlugin] = [
    InfoPlistPlugin(),
    MachOPlugin(),
    SigningPlugin(),
    SecretsPlugin(),
    FrameworksPlugin(),
  ]

  public func scan(
    ipa: URL, acquisition: AcquisitionInfo = AcquisitionInfo(method: "local"),
    limits: ExtractionLimits = .default, now: Date = Date()
  ) throws -> ScanReport {
    let context = try ScanContext(ipaPath: ipa, limits: limits)
    var findings: [Finding] = []
    var checks: [CheckRecord] = []
    var components: [Component] = []
    for plugin in plugins {
      let result = plugin.scan(context)
      findings += result.findings.map {
        var f = $0
        f.plugin = plugin.id
        return f
      }
      checks += result.checks.map {
        var c = $0
        c.plugin = plugin.id
        return c
      }
      components += result.components
    }
    findings.sort { ($0.severity, $1.id) > ($1.severity, $0.id) }

    var limitations = context.archive.skippedSymlinks.map { "Symlink entry not followed: \($0)" }
    limitations += checks.filter {
      $0.outcome == .notTested || $0.outcome == .failed || $0.outcome == .partial
    }
    .map { "\($0.check) [\($0.outcome.rawValue)]: \($0.reason ?? "no reason recorded")" }
    if acquisition.fairplay == "failed" || acquisition.fairplay == "unsupported" {
      limitations.append(
        "FairPlay decryption \(acquisition.fairplay): \(acquisition.fairplayDetail ?? "")")
    }

    let attributes = try? FileManager.default.attributesOfItem(atPath: ipa.path)
    let plist = context.infoPlist
    return ScanReport(
      generatedAt: ISO8601DateFormatter().string(from: now),
      tool: .init(plugins: plugins.map(\.id)),
      environment: .current,
      source: .init(
        file: ipa.lastPathComponent, sha256: context.ipaSHA256,
        sizeBytes: (attributes?[.size] as? NSNumber)?.uint64Value ?? 0, acquisition: acquisition),
      app: .init(
        bundleID: plist["CFBundleIdentifier"] as? String,
        name: (plist["CFBundleDisplayName"] ?? plist["CFBundleName"]) as? String,
        version: plist["CFBundleShortVersionString"] as? String,
        build: plist["CFBundleVersion"] as? String,
        minimumOS: plist["MinimumOSVersion"] as? String,
        executable: plist["CFBundleExecutable"] as? String,
        path: context.appRoot),
      summary: Self.summarize(findings: findings, checks: checks),
      findings: findings,
      checks: checks,
      mastgCoverage: MASTGCoverage.build(checks: checks, findings: findings),
      components: components,
      limitations: limitations)
  }

  static func summarize(findings: [Finding], checks: [CheckRecord]) -> ScanReport.Summary {
    var bySeverity = Dictionary(uniqueKeysWithValues: Severity.allCases.map { ($0.rawValue, 0) })
    for f in findings where f.status == .confirmed || f.status == .potential {
      bySeverity[f.severity.rawValue, default: 0] += 1
    }
    return .init(
      bySeverity: bySeverity,
      byStatus: Dictionary(grouping: findings, by: \.status.rawValue).mapValues(\.count),
      total: findings.count,
      checksByOutcome: Dictionary(grouping: checks, by: \.outcome.rawValue).mapValues(\.count))
  }
}

extension ScanReport {
  /// Marks each finding new/unchanged against a previous report and lists resolved fingerprints.
  public mutating func applyBaseline(_ previous: ScanReport, file: String) {
    let old = Set(previous.findings.map(\.fingerprint))
    let current = Set(findings.map(\.fingerprint))
    for i in findings.indices {
      findings[i].baselineState = old.contains(findings[i].fingerprint) ? "unchanged" : "new"
    }
    baseline = .init(
      file: file,
      new: findings.filter { $0.baselineState == "new" }.count,
      unchanged: findings.filter { $0.baselineState == "unchanged" }.count,
      resolved: old.subtracting(current).sorted())
  }
}
