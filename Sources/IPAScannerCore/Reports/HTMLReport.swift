import Foundation

private func esc(_ s: String) -> String {
  var out = ""
  out.reserveCapacity(s.count)
  for ch in s {
    switch ch {
    case "&": out += "&amp;"
    case "<": out += "&lt;"
    case ">": out += "&gt;"
    case "\"": out += "&quot;"
    case "'": out += "&#39;"
    default: out.append(ch)
    }
  }
  return out
}

private func row(_ cells: [String], header: Bool = false) -> String {
  let tag = header ? "th" : "td"
  return "<tr>" + cells.map { "<\(tag)>\($0)</\(tag)>" }.joined() + "</tr>"
}

private func table(_ head: [String], _ rows: [[String]]) -> String {
  "<div class=\"scroll\"><table><thead>\(row(head.map(esc), header: true))</thead><tbody>"
    + rows.map { row($0) }.joined() + "</tbody></table></div>"
}

private func badge(_ value: String) -> String {
  "<span class=\"b b-\(esc(value))\">\(esc(value))</span>"
}

private func evidenceText(_ v: JSONValue) -> String {
  if case .string(let s) = v { return s }
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
  return (try? encoder.encode(v)).map { String(decoding: $0, as: UTF8.self) } ?? ""
}

/// Only http(s) becomes a link; anything else (javascript:, data:, ...) stays inert text.
private func reference(_ url: String) -> String {
  let lower = url.trimmingCharacters(in: .whitespaces).lowercased()
  if lower.hasPrefix("https://") || lower.hasPrefix("http://") {
    return "<a href=\"\(esc(url))\" rel=\"noopener noreferrer\">\(esc(url))</a>"
  }
  return esc(url)
}

extension ScanReport {
  public func htmlReport() -> String {
    let sorted = findings.sorted {
      $0.severity != $1.severity ? $0.severity > $1.severity : $0.id < $1.id
    }
    let a = source.acquisition
    var h = """
      <!doctype html>
      <html lang="en"><head><meta charset="utf-8">
      <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>IPA Scanner report: \(esc(app.bundleID ?? source.file))</title>
      <style>\(Self.css)</style></head><body><main>
      <h1>IPA Scanner report</h1>
      <p class="warn"><strong>Untested does not mean safe.</strong> This is static analysis of the IPA package only. Items marked not tested, partially tested, or requiring dynamic analysis were not verified. \(esc(scope))</p>

      """

    h +=
      "<h2>App</h2>"
      + table(
        ["Field", "Value"],
        [
          ["Name", esc(app.name ?? "-")], ["Bundle ID", esc(app.bundleID ?? "-")],
          ["Version", esc("\(app.version ?? "-") (\(app.build ?? "-"))")],
          ["Minimum OS", esc(app.minimumOS ?? "-")], ["Executable", esc(app.executable ?? "-")],
          ["IPA file", esc(source.file)], ["IPA SHA-256", "<code>\(esc(source.sha256))</code>"],
          ["IPA size (bytes)", String(source.sizeBytes)],
          ["Generated", esc(generatedAt)],
          [
            "Tool",
            esc("\(tool.name) \(tool.version); plugins: \(tool.plugins.joined(separator: ", "))"),
          ],
        ])

    h +=
      "<h2>Acquisition</h2>"
      + table(
        ["Field", "Value"],
        [
          ["Method", esc(a.method)], ["ipatool version", esc(a.ipatoolVersion ?? "-")],
          ["FairPlay", badge(a.fairplay) + " " + esc(a.fairplayDetail ?? "")],
          ["Encrypted IPA SHA-256", "<code>\(esc(a.encryptedIPASHA256 ?? "-"))</code>"],
          ["Attempts", a.attempts.map(String.init) ?? "-"],
          ["Downloaded", esc(a.downloadedAt ?? "-")],
        ])

    h +=
      "<h2>Analysis environment</h2>"
      + table(
        ["Field", "Value"],
        [["OS", esc(environment.os)], ["Architecture", esc(environment.arch)]])
    h += "<ul>" + environment.notes.map { "<li>\(esc($0))</li>" }.joined() + "</ul>"

    h += "<h2>Severity (confirmed + potential)</h2><p>"
    for s in Severity.allCases.reversed() {
      h +=
        "<span class=\"count\">\(badge(s.rawValue)) \(summary.bySeverity[s.rawValue] ?? 0)</span> "
    }
    h += "</p>"

    h += "<h2>Coverage</h2><p>Checks by outcome: "
    h += summary.checksByOutcome.sorted { $0.key < $1.key }
      .map { "\(badge($0.key)) \($0.value)" }.joined(separator: " &middot; ")
    h += "</p>"
    let gaps = checks.filter { $0.outcome == .notTested || $0.outcome == .partial }
    if !gaps.isEmpty {
      h += table(
        ["Check", "Outcome", "Reason"],
        gaps.map {
          [esc($0.check), badge($0.outcome.rawValue), esc($0.reason ?? "no reason recorded")]
        })
    }

    h += "<h2>Findings (\(findings.count))</h2>"
    if sorted.isEmpty {
      h += "<p>No findings. This is not proof that the app is secure.</p>"
    } else {
      h += table(
        ["Severity", "Status", "Confidence", "ID", "Title", "Location"],
        sorted.map {
          [
            badge($0.severity.rawValue), badge($0.status.rawValue), badge($0.confidence.rawValue),
            esc($0.id), esc($0.title), esc($0.location ?? "-"),
          ]
        })
      for f in sorted {
        h += "<details><summary>\(badge(f.severity.rawValue)) \(badge(f.status.rawValue)) "
        h += "<code>\(esc(f.id))</code> \(esc(f.title))"
        if let s = f.baselineState { h += " " + badge("baseline: \(s)") }
        h += "</summary><div class=\"detail\">"
        h += "<p>\(esc(f.description))</p>"
        if !f.impact.isEmpty { h += "<h4>Impact</h4><p>\(esc(f.impact))</p>" }
        if !f.remediation.isEmpty { h += "<h4>Remediation</h4><p>\(esc(f.remediation))</p>" }
        if !f.evidence.isEmpty {
          h +=
            "<h4>Evidence</h4>"
            + table(
              ["Key", "Value"],
              f.evidence.sorted { $0.key < $1.key }.map {
                [esc($0.key), esc(evidenceText($0.value))]
              })
        }
        let tags = f.masvs + f.mastg
        if !tags.isEmpty { h += "<p>Mapping: \(esc(tags.joined(separator: ", ")))</p>" }
        if !f.references.isEmpty {
          h +=
            "<h4>References</h4><ul>"
            + f.references.map { "<li>\(reference($0))</li>" }.joined() + "</ul>"
        }
        h += "</div></details>\n"
      }
    }

    h += "<h2>OWASP MASVS summary</h2>"
    h += table(
      [
        "Category", "Findings", "Tested", "Partially", "Not tested", "Dynamic needed",
        "Not implemented",
      ],
      MASVSCatalog.categories.map { cat in
        let tests = mastgCoverage.filter { $0.test.category == cat }
        func n(_ s: MASTGCoverage.State) -> String { String(tests.filter { $0.state == s }.count) }
        let count = findings.filter {
          $0.masvs.contains(cat) && ($0.status == .confirmed || $0.status == .potential)
        }.count
        return [
          esc(cat), String(count), n(.tested), n(.partiallyTested), n(.notTested),
          n(.requiresDynamicAnalysis), n(.notImplemented),
        ]
      })

    let dynamic = mastgCoverage.filter { $0.state == .requiresDynamicAnalysis }
    h += "<h2>MASTG tests requiring dynamic analysis (\(dynamic.count))</h2>"
    h += table(
      ["Test", "Category", "Title"],
      dynamic.map { [esc($0.test.id), esc($0.test.category), esc($0.test.title)] })

    let untested = mastgCoverage.filter {
      $0.state == .notTested || $0.state == .partiallyTested || $0.state == .notImplemented
    }
    h += "<h2>Untested items</h2><p>These MASTG tests were not (fully) covered by this scan.</p>"
    h += "<details><summary>\(untested.count) MASTG tests</summary>"
    h += table(
      ["Test", "State", "Title"],
      untested.map { [esc($0.test.id), badge($0.state.rawValue), esc($0.test.title)] })
    h += "</details>"
    let notTestedFindings = findings.filter { $0.status == .notTested }
    if !notTestedFindings.isEmpty {
      h += table(
        ["ID", "Title", "Reason"],
        notTestedFindings.map { [esc($0.id), esc($0.title), esc($0.description)] })
    }

    h += "<h2>SBOM components (\(components.count))</h2>"
    h += table(
      ["Name", "Version", "Version confidence", "Path", "purl"],
      components.map {
        [
          esc($0.name), esc($0.version ?? "unknown"), badge($0.versionConfidence.rawValue),
          esc($0.path), esc($0.purl ?? "-"),
        ]
      })

    h +=
      "<h2>Limitations</h2><ul>"
      + limitations.map { "<li>\(esc($0))</li>" }.joined() + "</ul>"

    if let b = baseline {
      h +=
        "<h2>Baseline</h2>"
        + table(
          ["Field", "Value"],
          [
            ["File", esc(b.file)], ["New", String(b.new)], ["Unchanged", String(b.unchanged)],
            ["Resolved", String(b.resolved.count)],
          ])
      if !b.resolved.isEmpty {
        h += "<ul>" + b.resolved.map { "<li><code>\(esc($0))</code></li>" }.joined() + "</ul>"
      }
    }
    return h + "</main></body></html>\n"
  }

  private static let css = """
    :root{--bg:#fff;--fg:#1b1f24;--mut:#57606a;--line:#d0d7de;--card:#f6f8fa;--warn:#fff8c5}
    @media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--mut:#8b949e;--line:#30363d;--card:#161b22;--warn:#3b2e00}}
    body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}
    main{max-width:1100px;margin:0 auto;padding:16px}
    h2{margin-top:2em;border-bottom:1px solid var(--line)}
    .scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;margin:.5em 0}
    th,td{border:1px solid var(--line);padding:4px 8px;text-align:left;vertical-align:top;word-break:break-word}
    th{background:var(--card)}code{background:var(--card);padding:0 3px;border-radius:3px}
    .warn{background:var(--warn);padding:8px 12px;border-radius:6px}
    details{border:1px solid var(--line);border-radius:6px;margin:6px 0;padding:6px 10px}
    .detail{padding:4px 0}a{color:#0969da}
    .b{display:inline-block;padding:0 6px;border-radius:10px;font-size:12px;border:1px solid var(--line);background:var(--card)}
    .b-critical,.b-high{background:#cf222e;color:#fff}.b-medium{background:#bf8700;color:#fff}
    .b-low{background:#0969da;color:#fff}.b-confirmed{border-color:#cf222e}.b-potential{border-color:#bf8700}
    .count{margin-right:12px}
    """
}
