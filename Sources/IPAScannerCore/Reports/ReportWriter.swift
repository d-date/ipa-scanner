import Foundation

#if canImport(Glibc)
  import Glibc
#endif

public enum ReportFormat: String, CaseIterable, Sendable {
  case json, html, sarif, cyclonedx

  public var fileName: String {
    switch self {
    case .json: "report.json"
    case .html: "report.html"
    case .sarif: "report.sarif"
    case .cyclonedx: "sbom.cdx.json"
    }
  }

  /// Parses a comma-separated list such as `json,html`.
  public static func parse(_ list: String) throws -> [ReportFormat] {
    let parts = list.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
    guard !parts.isEmpty else { throw ScanError.io("no report format given") }
    return try parts.map {
      guard let f = ReportFormat(rawValue: $0) else {
        throw ScanError.io(
          "unknown report format '\($0)' (expected \(allCases.map(\.rawValue).joined(separator: ",")))"
        )
      }
      return f
    }
  }
}

/// Creates `dir` with mode 0700 if needed and refuses a symlink in its place.
public func prepareOutputDirectory(_ dir: URL) throws {
  let fm = FileManager.default
  if let type = try? fm.attributesOfItem(atPath: dir.path)[.type] as? FileAttributeType {
    guard type == .typeDirectory else {
      throw ScanError.io("\(dir.path) is a symlink or not a directory; refusing to write there")
    }
    return
  }
  try fm.createDirectory(
    at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
}

/// Writes the requested reports (files 0600; reports may contain sensitive app details).
@discardableResult
public func writeReports(_ report: ScanReport, formats: [ReportFormat], to dir: URL) throws
  -> [URL]
{
  try prepareOutputDirectory(dir)
  var written: [URL] = []
  for format in formats {
    let data: Data
    switch format {
    case .json: data = try report.jsonData()
    case .html: data = Data(report.htmlReport().utf8)
    case .sarif:
      let log = report.sarifLog()
      let problems = log.validate()
      guard problems.isEmpty else { throw ScanError.io("invalid SARIF: \(problems)") }
      data = try log.jsonData()
    case .cyclonedx:
      let bom = report.cycloneDXBOM()
      let problems = bom.validate()
      guard problems.isEmpty else { throw ScanError.io("invalid CycloneDX: \(problems)") }
      data = try bom.jsonData()
    }
    let url = dir.appendingPathComponent(format.fileName)
    // O_NOFOLLOW fails on a symlink at the final path component instead of writing through it.
    let fd = open(url.path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0o600)
    guard fd >= 0 else {
      throw ScanError.io("cannot write \(url.path): \(String(cString: strerror(errno)))")
    }
    fchmod(fd, 0o600)
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    try handle.write(contentsOf: data)
    try handle.close()
    written.append(url)
  }
  return written
}
