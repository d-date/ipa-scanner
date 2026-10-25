import Foundation
import SARIFKit

extension ScanReport {
  public func sarifLog() -> SARIFLog {
    let actionable = findings.filter {
      $0.status == .confirmed || $0.status == .potential || $0.status == .informational
    }
    var rules: [ReportingDescriptor] = []
    var ruleIndex: [String: Int] = [:]
    for f in actionable where ruleIndex[f.id] == nil {
      ruleIndex[f.id] = rules.count
      rules.append(
        ReportingDescriptor(
          id: f.id, shortDescription: Message(text: f.title),
          help: f.remediation.isEmpty ? nil : Message(text: f.remediation),
          properties: [
            "tags": .array(([f.category] + f.masvs + f.mastg).map { .string($0) }),
            "security-severity": .string(Self.securitySeverity(f.severity)),
            "precision": .string(f.confidence.rawValue),
          ]))
    }

    let results = actionable.map { f in
      SARIFKit.Result(
        ruleId: f.id, ruleIndex: ruleIndex[f.id], level: Self.level(f.severity),
        kind: f.status == .confirmed ? .fail : (f.status == .potential ? .review : .informational),
        message: Message(text: f.description.isEmpty ? f.title : f.description),
        locations: f.location.map { path in
          [
            SARIFKit.Location(
              physicalLocation: PhysicalLocation(
                artifactLocation: ArtifactLocation(
                  uri: path.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? path,
                  uriBaseId: "IPAROOT")))
          ]
        },
        partialFingerprints: ["ipaScanner/v1": f.fingerprint])
    }

    // Untested is not "no issue": surface it as notifications so it never reads as a clean pass.
    var notifications = findings.filter { $0.status == .notTested || $0.status == .notApplicable }
      .map {
        SARIFKit.Notification(
          level: .note,
          message: Message(text: "[\($0.status.rawValue)] \($0.title): \($0.description)"))
      }
    notifications += checks.filter { $0.outcome == .notTested || $0.outcome == .failed }.map {
      SARIFKit.Notification(
        level: $0.outcome == .failed ? .warning : .note,
        message: Message(
          text: "[\($0.outcome.rawValue)] \($0.check): \($0.reason ?? "no reason recorded")"))
    }

    return SARIFLog(runs: [
      Run(
        tool: SARIFKit.Tool(
          driver: ToolComponent(
            name: tool.name, version: tool.version, informationUri: ToolInfo.informationURI,
            rules: rules)),
        results: results,
        invocations: [
          Invocation(executionSuccessful: true, toolExecutionNotifications: notifications)
        ],
        originalUriBaseIds: ["IPAROOT": ArtifactLocation(uri: "ipa:///")],
        properties: [
          "ipaSha256": .string(source.sha256), "bundleId": .string(app.bundleID ?? ""),
        ])
    ])
  }

  static func level(_ s: Severity) -> Level {
    switch s {
    case .critical, .high: .error
    case .medium: .warning
    case .low, .info: .note
    }
  }

  static func securitySeverity(_ s: Severity) -> String {
    switch s {
    case .critical: "9.5"
    case .high: "8.0"
    case .medium: "5.5"
    case .low: "3.0"
    case .info: "0.0"
    }
  }
}
