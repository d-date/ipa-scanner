import Foundation
import MachOInspector

/// Inventory of embedded frameworks and dylibs, mapped to purls through an explicit table.
public struct FrameworksPlugin: ScannerPlugin {
  public let id = "frameworks"
  public let summary =
    "Embedded frameworks/dylibs inventory with purls for known SDKs; optional OSV vulnerability lookup"

  private let osv: OSVClient?

  /// Network access happens only when `osv` is supplied.
  public init(osv: OSVClient? = nil) { self.osv = osv }

  public func scan(_ context: ScanContext) -> PluginResult {
    var components: [Component] = []
    for fw in BundleLayout.frameworks(context) {
      components.append(frameworkComponent(fw, context))
    }
    for dylib in BundleLayout.dylibs(context) {
      components.append(dylibComponent(dylib, context))
    }

    var findings: [Finding] = []
    var checks: [CheckRecord] = []
    let inventoryMethod = "Frameworks/*.framework Info.plist and Frameworks/*.dylib enumeration"
    checks.append(
      CheckRecord(
        plugin: id, check: "sdk-inventory", method: inventoryMethod, outcome: .partial,
        reason:
          "statically linked SDKs (SwiftPM/CocoaPods static libraries) are not visible as separate components",
        masvs: ["MASVS-CODE"], mastg: ["MASTG-TEST-0275"]))

    if components.isEmpty {
      checks[0] = CheckRecord(
        plugin: id, check: "sdk-inventory", method: inventoryMethod, outcome: .partial,
        reason:
          "no Frameworks/*.framework or *.dylib found; statically linked SDKs are not visible",
        masvs: ["MASVS-CODE"], mastg: ["MASTG-TEST-0275"])
    }

    // Vulnerability matching.
    let matchable = components.filter {
      $0.purl != nil && $0.version != nil && $0.versionConfidence == .high
    }
    let unmatched = components.filter { c in !matchable.contains { $0.path == c.path } }
    func reason(_ c: Component) -> String {
      if c.purl == nil { return "no known SDK mapping for \(c.bundleIdentifier ?? c.name)" }
      return
        "version \(c.version ?? "unknown") is not trustworthy (confidence \(c.versionConfidence.rawValue))"
    }
    var vulnFindings: [Finding] = []
    var matchOutcome: CheckRecord.Outcome
    var matchReason: String?
    if let osv {
      if matchable.isEmpty {
        matchOutcome = .notTested
        matchReason =
          components.isEmpty
          ? "no embedded components"
          : "no component has both a known purl and a high-confidence version"
      } else {
        do {
          let purls = matchable.compactMap(\.purl)
          let result = try osv.query(purls: purls)
          for c in matchable {
            guard let purl = c.purl else { continue }
            for v in result[purl] ?? [] {
              vulnFindings.append(
                Finding(
                  id: "IOS-SDK-VULN",
                  title: "Known vulnerability \(v.id) in \(c.name) \(c.version ?? "")",
                  severity: v.severity, confidence: .medium, status: .potential,
                  category: "dependencies", masvs: ["MASVS-CODE"], mastg: ["MASTG-TEST-0275"],
                  location: c.path,
                  evidence: [
                    "key": .string("\(purl)|\(v.id)"), "osv_id": .string(v.id),
                    "aliases": .array(v.aliases.map { .string($0) }), "purl": .string(purl),
                    "version": .string(c.version ?? ""),
                    "severity_source": .string(
                      v.severityLabel == nil
                        ? "default (no label in OSV record)" : "OSV database_specific.severity"),
                    "summary": v.summary.map { .string($0) } ?? .null,
                    "version_source": "framework Info.plist (not verified against the binary)",
                  ],
                  description:
                    "OSV lists \(v.id) for \(purl). The version comes from the framework's Info.plist and may not match the compiled code, and the vulnerable code path may not be reachable.",
                  impact: v.summary ?? "See the advisory.",
                  remediation: "Review the advisory and update the SDK to a fixed version.",
                  references: ["https://osv.dev/vulnerability/\(v.id)"]))
            }
          }
          if unmatched.isEmpty {
            matchOutcome = .completed
          } else {
            matchOutcome = .partial
            matchReason =
              "\(unmatched.count) component(s) not matched: "
              + unmatched.prefix(10).map { "\($0.name) (\(reason($0)))" }.joined(separator: "; ")
          }
        } catch {
          matchOutcome = .failed
          matchReason = "OSV lookup failed: \(error)"
        }
      }
    } else {
      matchOutcome = .notTested
      matchReason = "OSV lookup not enabled; no vulnerability matching was performed"
    }
    checks.append(
      CheckRecord(
        plugin: id, check: "sdk-vulnerability-matching",
        method:
          "OSV querybatch by purl for components with a known mapping and high-confidence version",
        outcome: matchOutcome, reason: matchReason, masvs: ["MASVS-CODE"],
        mastg: ["MASTG-TEST-0275"]))
    findings += vulnFindings

    if !components.isEmpty {
      findings.append(
        Finding(
          id: "IOS-SDK-001", title: "Embedded frameworks and libraries", severity: .info,
          confidence: .high, status: .informational, category: "dependencies",
          masvs: ["MASVS-CODE"], mastg: ["MASTG-TEST-0275"],
          location: "\(context.appRoot)/Frameworks",
          evidence: [
            "key": "sdk-list",
            "count": .int(components.count),
            "components": .array(
              components.prefix(200).map {
                .string(
                  "\($0.name) \($0.version ?? "?") [\($0.versionConfidence.rawValue)]\($0.purl.map { " \($0)" } ?? "")"
                )
              }),
            "not_matched_for_vulnerabilities": .array(
              unmatched.prefix(200).map { .string("\($0.name): \(reason($0))") }),
          ],
          description:
            "Components found under Frameworks. Components without a known purl or a trustworthy version are not matched against vulnerability data; that is not a statement that they are free of vulnerabilities.",
          remediation:
            "Keep third-party SDKs updated and review their privacy manifests and licenses."))
    }
    let lowVersion = components.filter { $0.versionConfidence == .low }
    if !lowVersion.isEmpty {
      findings.append(
        Finding(
          id: "IOS-SDK-002", title: "SDK version could not be determined", severity: .info,
          confidence: .high, status: .notTested, category: "dependencies",
          masvs: ["MASVS-CODE"], mastg: ["MASTG-TEST-0275"],
          location: "\(context.appRoot)/Frameworks",
          evidence: [
            "key": "unknown-versions",
            "components": .array(lowVersion.prefix(200).map { .string($0.path) }),
          ],
          description:
            "\(lowVersion.count) component(s) have no reliable version (missing or template Info.plist version), so vulnerability matching was not possible for them.",
          remediation:
            "Provide an SBOM from the build system (Package.resolved / Podfile.lock) for exact versions."
        ))
    }
    return PluginResult(findings: findings, checks: checks, components: components)
  }

  // MARK: - Components

  static func isTemplateVersion(short: String?, build: String?) -> Bool {
    short == "1.0" && (build == "1" || build == nil)
  }

  static func versionInfo(short: String?, build: String?) -> (String?, Confidence) {
    let s = short?.trimmingCharacters(in: .whitespaces).nonEmpty
    let b = build?.trimmingCharacters(in: .whitespaces).nonEmpty
    if let s, !isTemplateVersion(short: s, build: b) { return (s, .high) }
    if let b, b != "1" { return (b, .medium) }
    return (s ?? b, .low)
  }

  private func frameworkComponent(_ fw: BundleLayout.Bundle, _ context: ScanContext) -> Component {
    let plist = context.plist(at: fw.path + "/Info.plist")
    let bundleID = plist?["CFBundleIdentifier"] as? String
    let short = plist?["CFBundleShortVersionString"] as? String
    let build = plist?["CFBundleVersion"] as? String
    let (version, confidence) = Self.versionInfo(short: short, build: build)

    var evidence: [String] = []
    if plist == nil { evidence.append("Info.plist missing or unreadable") }
    if let bundleID { evidence.append("CFBundleIdentifier=\(bundleID)") }
    if let short { evidence.append("CFBundleShortVersionString=\(short)") }
    if let build { evidence.append("CFBundleVersion=\(build)") }
    if Self.isTemplateVersion(short: short, build: build) {
      evidence.append("version looks like the Xcode template default")
    }

    var purl: String?
    if let bundleID, let entry = SDKCatalog.lookup(bundleID) {
      purl = entry.purlBase + (confidence == .low ? "" : version.map { "@\($0)" } ?? "")
      evidence.append("bundle identifier mapped to \(entry.displayName) by the built-in SDK table")
    }

    let prefix = fw.path + "/"
    var licenses: [String] = []
    for e in context.archive.entries where e.kind == .file && e.path.hasPrefix(prefix) {
      let n = (e.path as NSString).lastPathComponent
      let u = n.uppercased()
      if u.hasPrefix("LICENSE") || u.hasPrefix("COPYING") || u.hasSuffix(".LICENSE") {
        licenses.append(e.path)
      } else if n == "PrivacyInfo.xcprivacy" {
        evidence.append("PrivacyInfo.xcprivacy present")
      }
    }

    let (sha, team) = binaryFacts(fw.executablePath, context)
    if sha == nil {
      evidence.append("executable \(fw.executablePath) not hashed (missing or unreadable)")
    }
    return Component(
      name: fw.name, bundleIdentifier: bundleID, version: version, versionConfidence: confidence,
      path: fw.path, executableSHA256: sha, teamIdentifier: team, licenseFiles: licenses.sorted(),
      purl: purl, evidence: evidence)
  }

  private func dylibComponent(_ path: String, _ context: ScanContext) -> Component {
    var name = (path as NSString).lastPathComponent
    name = String(name.dropLast(".dylib".count))
    let (sha, team) = binaryFacts(path, context)
    return Component(
      name: name, version: nil, versionConfidence: .low, path: path, executableSHA256: sha,
      teamIdentifier: team,
      evidence: ["standalone dylib; no Info.plist, version unknown"]
        + (sha == nil ? ["dylib not hashed (unreadable)"] : []))
  }

  private func binaryFacts(_ path: String, _ context: ScanContext) -> (String?, String?) {
    guard BundleLayout.isFile(context, path),
      let data = try? context.read(path, maxBytes: context.maxBinaryBytes)
    else {
      return (nil, nil)
    }
    var team: String?
    if case .success(let file) = context.machO(at: path) {
      team =
        file.slices.lazy.compactMap { $0.codeSignature?.codeDirectories.first?.teamIdentifier }
        .first
    }
    return (ScanContext.sha256(data), team)
  }
}

extension String {
  fileprivate var nonEmpty: String? { isEmpty ? nil : self }
}
