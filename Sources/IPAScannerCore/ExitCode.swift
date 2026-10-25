import Foundation

/// `--fail-on` values.
public enum FailThreshold: String, CaseIterable, Sendable {
  case critical, high, medium, low, info, none

  public var severity: Severity? { Severity(rawValue: rawValue) }
}

/// Process exit codes: 0 ok, 1 scan/acquisition error, 2 gating findings. (64 usage comes from ArgumentParser.)
public func scanExitCode(_ result: Result<ScanReport, any Error>, failOn: FailThreshold) -> Int32 {
  guard case .success(let report) = result else { return 1 }
  guard let severity = failOn.severity else { return 0 }
  return report.gatingFindings(atLeast: severity).isEmpty ? 0 : 2
}
