import Foundation

/// Info.plist and App Transport Security configuration.
public struct InfoPlistPlugin: ScannerPlugin {
  public let id = "info-plist"
  public let summary =
    "Info.plist: ATS (with iOS 10+ precedence rules), URL schemes, document types, file sharing, privacy strings"

  public init() {}

  public func scan(_ context: ScanContext) -> PluginResult {
    let plist = context.infoPlist
    let location = "\(context.appRoot)/Info.plist"
    var result = PluginResult()
    result.findings += ATSAnalyzer.analyze(
      plist["NSAppTransportSecurity"], minimumOS: plist["MinimumOSVersion"] as? String,
      location: location)
    result.checks.append(
      CheckRecord(
        plugin: id, check: "ats-configuration",
        method: "Info.plist NSAppTransportSecurity key interpretation",
        outcome: .completed, masvs: ["MASVS-NETWORK"],
        mastg: ["MASTG-TEST-0322", "MASTG-TEST-0342", "MASTG-TEST-0385"]))

    // URL schemes
    let urlTypes = plist["CFBundleURLTypes"] as? [Any] ?? []
    let schemes = urlTypes.compactMap { ($0 as? [String: Any])?["CFBundleURLSchemes"] as? [Any] }
      .flatMap { $0 }.compactMap { $0 as? String }
    if !schemes.isEmpty {
      result.findings.append(
        Finding(
          id: "IOS-PLIST-001", title: "Custom URL schemes registered", severity: .info,
          confidence: .high,
          status: .informational, category: "platform-interaction", masvs: ["MASVS-PLATFORM"],
          mastg: ["MASTG-TEST-0370", "MASTG-TEST-0371"], location: location,
          evidence: [
            "key": "CFBundleURLTypes", "schemes": .array(Set(schemes).sorted().map { .string($0) }),
          ],
          description:
            "The app registers custom URL schemes. Any app can register the same scheme and any web page can invoke it.",
          impact:
            "Handlers that act on URL parameters without validation or source checks can be abused for injection or unwanted actions.",
          remediation:
            "Validate every URL parameter, do not perform sensitive actions from URL input without user confirmation, and prefer Universal Links.",
          references: [
            "https://developer.apple.com/documentation/xcode/defining-a-custom-url-scheme-for-your-app"
          ]))
    }
    result.checks.append(
      CheckRecord(
        plugin: id, check: "url-schemes",
        method:
          "Info.plist CFBundleURLTypes enumeration; handler code needs manual or dynamic review",
        outcome: .partial,
        reason: "Handler validation logic cannot be assessed from Info.plist alone",
        masvs: ["MASVS-PLATFORM"], mastg: ["MASTG-TEST-0370", "MASTG-TEST-0371"]))

    // Document handling and file sharing
    let fileSharing = plist["UIFileSharingEnabled"] as? Bool == true
    let inPlace = plist["LSSupportsOpeningDocumentsInPlace"] as? Bool == true
    if fileSharing {
      result.findings.append(
        Finding(
          id: "IOS-PLIST-002", title: "Documents directory exposed through file sharing",
          severity: .low, confidence: .high,
          status: .potential, category: "data-storage", masvs: ["MASVS-STORAGE"],
          location: location,
          evidence: [
            "key": "UIFileSharingEnabled", "value": true,
            "LSSupportsOpeningDocumentsInPlace": .bool(inPlace),
          ],
          description:
            "UIFileSharingEnabled makes the app's Documents directory visible in Finder/iTunes\(inPlace ? " and, with LSSupportsOpeningDocumentsInPlace, in the Files app" : "").",
          impact:
            "Anything written to Documents (databases, caches, tokens) can be copied off the device by anyone with physical access to an unlocked device.",
          remediation:
            "Keep sensitive data in Library/Application Support or the Keychain; only place user-facing documents in Documents."
        ))
    } else if inPlace {
      result.findings.append(
        Finding(
          id: "IOS-PLIST-003", title: "Open documents in place enabled", severity: .info,
          confidence: .high,
          status: .informational, category: "data-storage", masvs: ["MASVS-STORAGE"],
          location: location,
          evidence: ["key": "LSSupportsOpeningDocumentsInPlace", "value": true],
          description: "The app edits documents in place from other providers.",
          remediation:
            "Confirm document provider access is scoped and security-scoped URLs are released."))
    }
    let docTypes = (plist["CFBundleDocumentTypes"] as? [Any])?.count ?? 0
    let exported = (plist["UTExportedTypeDeclarations"] as? [Any])?.count ?? 0
    if docTypes + exported > 0 {
      result.findings.append(
        Finding(
          id: "IOS-PLIST-004", title: "Document types handled by the app", severity: .info,
          confidence: .high,
          status: .informational, category: "platform-interaction", masvs: ["MASVS-PLATFORM"],
          location: location,
          evidence: [
            "key": "CFBundleDocumentTypes", "document_types": .int(docTypes),
            "exported_types": .int(exported),
          ],
          description:
            "The app opens files from other apps. File parsers are an attack surface for untrusted input.",
          remediation:
            "Treat imported files as untrusted; validate formats and sizes before parsing."))
    }

    // Local network
    if plist["NSLocalNetworkUsageDescription"] != nil || plist["NSBonjourServices"] != nil {
      let services = (plist["NSBonjourServices"] as? [Any])?.compactMap { $0 as? String } ?? []
      result.findings.append(
        Finding(
          id: "IOS-PLIST-005", title: "Local network access declared", severity: .info,
          confidence: .high,
          status: .informational, category: "network-security",
          masvs: ["MASVS-NETWORK", "MASVS-PRIVACY"], location: location,
          evidence: [
            "key": "NSLocalNetworkUsageDescription",
            "bonjour_services": .array(services.map { .string($0) }),
          ],
          description: "The app requests local network access (Bonjour / LAN peers).",
          remediation:
            "Authenticate and encrypt LAN traffic; peers on the local network are not trusted."))
    }

    // Privacy purpose strings
    let usageKeys = plist.keys.filter { $0.hasPrefix("NS") && $0.hasSuffix("UsageDescription") }
      .sorted()
    let emptyKeys = usageKeys.filter {
      ((plist[$0] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }
    if !usageKeys.isEmpty {
      result.findings.append(
        Finding(
          id: "IOS-PRIV-001", title: "Protected resources requested", severity: .info,
          confidence: .high,
          status: .informational, category: "privacy", masvs: ["MASVS-PRIVACY"],
          mastg: ["MASTG-TEST-0360"], location: location,
          evidence: ["key": "UsageDescription", "keys": .array(usageKeys.map { .string($0) })],
          description: "The app declares purpose strings for these protected resources.",
          remediation:
            "Verify each resource is needed and the purpose string accurately describes the use."))
    }
    if !emptyKeys.isEmpty {
      result.findings.append(
        Finding(
          id: "IOS-PRIV-002", title: "Empty privacy purpose string", severity: .low,
          confidence: .high,
          status: .confirmed, category: "privacy", masvs: ["MASVS-PRIVACY"],
          mastg: ["MASTG-TEST-0360"], location: location,
          evidence: [
            "key": .string(emptyKeys.joined(separator: ",")),
            "keys": .array(emptyKeys.map { .string($0) }),
          ],
          description:
            "One or more purpose strings are empty, so users are not told why access is requested.",
          remediation: "Provide a specific, accurate purpose string for every protected resource."))
    }
    result.checks.append(
      CheckRecord(
        plugin: id, check: "privacy-purpose-strings", method: "Info.plist *UsageDescription keys",
        outcome: .partial,
        reason: "Whether purpose strings match the reachable API use needs code analysis",
        masvs: ["MASVS-PRIVACY"], mastg: ["MASTG-TEST-0360"]))

    if plist["ITSAppUsesNonExemptEncryption"] as? Bool == false {
      result.findings.append(
        Finding(
          id: "IOS-PLIST-006", title: "Export compliance: no non-exempt encryption declared",
          severity: .info,
          confidence: .high, status: .informational, category: "cryptography",
          masvs: ["MASVS-CRYPTO"], location: location,
          evidence: ["key": "ITSAppUsesNonExemptEncryption", "value": false],
          description: "The app declares it uses no non-exempt encryption.",
          remediation: "Confirm the declaration matches the cryptography actually shipped."))
    }
    result.checks.append(
      CheckRecord(
        plugin: id, check: "document-and-sharing-settings",
        method:
          "Info.plist UIFileSharingEnabled, LSSupportsOpeningDocumentsInPlace, CFBundleDocumentTypes, local network keys",
        outcome: .completed, masvs: ["MASVS-STORAGE", "MASVS-PLATFORM"]))
    return result
  }
}

/// Interprets ATS the way iOS does instead of flagging every key that exists.
enum ATSAnalyzer {
  static let references = [
    "https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity"
  ]

  static func analyze(_ raw: Any?, minimumOS: String?, location: String) -> [Finding] {
    guard let raw else { return [] }
    guard let ats = raw as? [String: Any] else {
      return [
        finding(
          "IOS-ATS-000", "Malformed NSAppTransportSecurity", .low, .medium, .potential, location,
          ["key": "NSAppTransportSecurity", "type": .string(String(describing: type(of: raw)))],
          "NSAppTransportSecurity is not a dictionary; iOS ignores it and applies default ATS.",
          "Fix the Info.plist so the intended policy is explicit.")
      ]
    }
    var findings: [Finding] = []
    let arbitrary = ats["NSAllowsArbitraryLoads"] as? Bool == true
    // iOS 10+: the presence of any of these keys makes the OS ignore NSAllowsArbitraryLoads.
    let overridingKeys = [
      "NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia",
      "NSAllowsLocalNetworking",
    ]
    .filter { ats[$0] != nil }
    let major = Int(minimumOS?.split(separator: ".").first ?? "") ?? 0

    if arbitrary {
      if overridingKeys.isEmpty {
        findings.append(
          finding(
            "IOS-ATS-001", "ATS allows arbitrary loads", .medium, .high, .confirmed, location,
            ["key": "NSAllowsArbitraryLoads", "value": true],
            "ATS is disabled for all connections not covered by an exception domain, so cleartext HTTP and weak TLS are allowed.",
            "Remove NSAllowsArbitraryLoads and add narrowly scoped NSExceptionDomains only where unavoidable.",
            impact:
              "Traffic to any host may be sent in cleartext or over weak TLS and can be read or modified on the network."
          ))
      } else {
        findings.append(
          finding(
            "IOS-ATS-001", "ATS allows arbitrary loads (ignored on iOS 10+)",
            major > 0 && major < 10 ? .medium : .info,
            .high, major > 0 && major < 10 ? .confirmed : .informational, location,
            [
              "key": "NSAllowsArbitraryLoads", "value": true,
              "overridden_by": .array(overridingKeys.map { .string($0) }),
              "minimum_os": .string(minimumOS ?? "unknown"),
            ],
            "NSAllowsArbitraryLoads is set, but because \(overridingKeys.joined(separator: ", ")) is also present iOS 10 and later ignore it\(major > 0 && major < 10 ? "; the app still supports iOS \(major), where it applies" : "").",
            "Remove NSAllowsArbitraryLoads; it only has effect on iOS 9 and earlier."))
      }
    }
    for (key, title, sev) in [
      ("NSAllowsArbitraryLoadsInWebContent", "ATS disabled for web content", Severity.low),
      ("NSAllowsArbitraryLoadsForMedia", "ATS disabled for AVFoundation media", Severity.low),
    ] where ats[key] as? Bool == true {
      findings.append(
        finding(
          "IOS-ATS-002", title, sev, .high, .potential, location,
          ["key": .string(key), "value": true],
          "\(key) lets the affected component load content over cleartext HTTP.",
          "Serve web/media content over HTTPS and remove the exception.",
          impact: "Content loaded by the component can be intercepted or replaced on the network."))
    }
    if ats["NSAllowsLocalNetworking"] as? Bool == true {
      findings.append(
        finding(
          "IOS-ATS-003", "ATS allows local networking", .info, .high, .informational, location,
          ["key": "NSAllowsLocalNetworking", "value": true],
          "Unqualified host names and .local domains may be loaded without ATS.",
          "Make sure LAN traffic carrying sensitive data is still encrypted."))
    }

    if let rawDomains = ats["NSExceptionDomains"] {
      if let domains = rawDomains as? [String: Any] {
        for (domain, rawSettings) in domains.sorted(by: { $0.key < $1.key }) {
          guard let s = rawSettings as? [String: Any] else { continue }
          for prefix in ["NSException", "NSThirdPartyException"] {
            findings += domainFindings(
              domain: domain, settings: s, prefix: prefix, globalArbitrary: arbitrary,
              location: location)
          }
        }
      } else {
        findings.append(
          finding(
            "IOS-ATS-000", "Malformed NSExceptionDomains", .low, .medium, .potential, location,
            ["key": "NSExceptionDomains"],
            "NSExceptionDomains is not a dictionary and is ignored by iOS.",
            "Fix the Info.plist structure."))
      }
    }

    if let pinned = ats["NSPinnedDomains"] as? [String: Any], !pinned.isEmpty {
      findings.append(
        finding(
          "IOS-ATS-010", "ATS certificate pinning configured", .info, .high, .informational,
          location,
          ["key": "NSPinnedDomains", "domains": .array(pinned.keys.sorted().map { .string($0) })],
          "Identity pinning is declared through NSPinnedDomains.",
          "Keep backup pins and a rotation plan.",
          mastg: ["MASTG-TEST-0385"]))
    }
    return findings
  }

  private static func domainFindings(
    domain: String, settings s: [String: Any], prefix: String, globalArbitrary: Bool,
    location: String
  ) -> [Finding] {
    var out: [Finding] = []
    let subdomains = s["NSIncludesSubdomains"] as? Bool == true
    let scope = subdomains ? "\(domain) and all subdomains" : domain
    let isLocal =
      domain == "localhost" || domain.hasSuffix(".local")
      || domain.allSatisfy { $0.isNumber || $0 == "." }
    let insecureKeys = [
      "\(prefix)AllowsInsecureHTTPLoads",
      prefix == "NSException"
        ? "NSTemporaryExceptionAllowsInsecureHTTPLoads"
        : "NSTemporaryThirdPartyExceptionAllowsInsecureHTTPLoads",
    ]
    if let key = insecureKeys.first(where: { s[$0] as? Bool == true }) {
      out.append(
        finding(
          "IOS-ATS-004", "Cleartext HTTP allowed for \(domain)",
          isLocal ? .info : (subdomains ? .medium : .low), .high,
          isLocal ? .informational : .confirmed, location,
          [
            "key": .string("NSExceptionDomains.\(domain).\(key)"), "value": true,
            "includes_subdomains": .bool(subdomains),
          ],
          "ATS permits unencrypted HTTP to \(scope).",
          "Serve \(domain) over HTTPS and remove the exception.",
          impact: isLocal
            ? "" : "Requests to \(scope) can be read or modified by a network attacker.",
          mastg: ["MASTG-TEST-0322"]))
    } else if globalArbitrary && s.keys.contains(where: { insecureKeys.contains($0) }) {
      out.append(
        finding(
          "IOS-ATS-005", "ATS re-enabled for \(domain)", .info, .high, .informational, location,
          ["key": .string("NSExceptionDomains.\(domain)")],
          "With NSAllowsArbitraryLoads set, this exception restores ATS for \(scope).",
          "No action needed."))
    }
    let tlsKey = "\(prefix)MinimumTLSVersion"
    if let tls = s[tlsKey] as? String, ["TLSv1.0", "TLSv1.1"].contains(tls) {
      out.append(
        finding(
          "IOS-ATS-006", "Weak minimum TLS version for \(domain)", isLocal ? .low : .medium, .high,
          .confirmed, location,
          ["key": .string("NSExceptionDomains.\(domain).\(tlsKey)"), "value": .string(tls)],
          "ATS accepts \(tls) for \(scope).", "Require TLS 1.2 or later (TLS 1.3 preferred).",
          impact: "Deprecated TLS versions have known weaknesses and allow downgrade attacks.",
          mastg: ["MASTG-TEST-0342"]))
    }
    let fsKey = "\(prefix)RequiresForwardSecrecy"
    if s[fsKey] as? Bool == false {
      out.append(
        finding(
          "IOS-ATS-007", "Forward secrecy not required for \(domain)", .low, .high, .confirmed,
          location,
          ["key": .string("NSExceptionDomains.\(domain).\(fsKey)"), "value": false],
          "ATS accepts non-forward-secret cipher suites for \(scope).",
          "Remove the exception and enable ECDHE ciphers on the server.",
          mastg: ["MASTG-TEST-0342"]))
    }
    return out
  }

  private static func finding(
    _ id: String, _ title: String, _ severity: Severity, _ confidence: Confidence,
    _ status: FindingStatus,
    _ location: String, _ evidence: [String: JSONValue], _ description: String,
    _ remediation: String,
    impact: String = "", mastg: [String] = ["MASTG-TEST-0322"]
  ) -> Finding {
    Finding(
      id: id, title: title, severity: severity, confidence: confidence, status: status,
      category: "network-security",
      masvs: ["MASVS-NETWORK"], mastg: mastg, location: location, evidence: evidence,
      description: description,
      impact: impact, remediation: remediation, references: references)
  }
}
