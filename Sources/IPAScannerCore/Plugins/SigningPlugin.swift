import Foundation
import MachOInspector

/// Code signature, entitlements and provisioning profile. Cryptographic validity is never verified.
public struct SigningPlugin: ScannerPlugin {
  public let id = "signing"
  public let summary =
    "Code signature, entitlements, embedded provisioning profile and inferred distribution type"

  public init() {}

  enum Distribution: String {
    case appStore = "app_store"
    case enterprise, development
    case adHoc = "ad_hoc"
    case unknown
  }

  private static let entMasvs = ["MASVS-RESILIENCE", "MASVS-PLATFORM", "MASVS-PRIVACY"]
  private static let entMastg = [
    "MASTG-TEST-0261", "MASTG-TEST-0362", "MASTG-TEST-0388", "MASTG-TEST-0395",
  ]

  public func scan(_ context: ScanContext) -> PluginResult {
    var findings: [Finding] = []
    var checks: [CheckRecord] = []
    func check(
      _ name: String, _ method: String, _ outcome: CheckRecord.Outcome, _ reason: String? = nil,
      masvs: [String] = Self.entMasvs, mastg: [String] = []
    ) {
      checks.append(
        CheckRecord(
          plugin: id, check: name, method: method, outcome: outcome, reason: reason, masvs: masvs,
          mastg: mastg))
    }

    // Code signature of the main executable.
    var signature: CodeSignature?
    var signatureArch = ""
    var signatureProblem: String?
    var mainLocation = context.mainExecutablePath ?? context.appRoot
    if let path = context.mainExecutablePath, BundleLayout.isFile(context, path) {
      mainLocation = path
      switch context.machO(at: path) {
      case .success(let file):
        if let s = file.slices.first(where: { $0.codeSignature != nil }) {
          signature = s.codeSignature
          signatureArch = s.architecture
        } else {
          signatureProblem =
            "main executable has no LC_CODE_SIGNATURE (or it could not be parsed: "
            + file.slices.flatMap(\.parseWarnings).prefix(2).joined(separator: "; ") + ")"
        }
      case .failure(let e):
        signatureProblem = "main executable is not a parsable Mach-O: \(e)"
      }
    } else {
      signatureProblem = "main executable not found in the archive"
    }

    let cd = signature?.codeDirectories.first
    if let signature, let cd {
      findings.append(
        Finding(
          id: "IOS-SIGN-100", title: "Code signature present (validity not verified)",
          severity: .info, confidence: .high, status: .informational, category: "code-signing",
          masvs: ["MASVS-RESILIENCE"], location: mainLocation,
          evidence: [
            "key": "code_signature", "architecture": .string(signatureArch),
            "identifier": .string(cd.identifier),
            "team_identifier": cd.teamIdentifier.map { .string($0) } ?? .null,
            "hash_types": .array(signature.codeDirectories.map { .string($0.hashTypeName) }),
            "cms_signature_present": .bool(signature.hasCMSSignature),
            "cms_signature_bytes": .int(signature.cmsSignatureSize),
            "requirements_present": .bool(signature.hasRequirements),
            "signature_verified": false,
          ],
          description:
            "A CodeDirectory\(signature.hasCMSSignature ? " and a CMS signature blob are" : " is") present. The scanner did not verify the CMS signature, the certificate chain or the page hashes, so this does not show the signature is valid.",
          remediation: "Verify with `codesign --verify --strict` on macOS."))
      check(
        "code-signature", "CodeDirectory, CMS and requirement blob presence in LC_CODE_SIGNATURE",
        .completed, masvs: ["MASVS-RESILIENCE"])
    } else {
      check(
        "code-signature", "CodeDirectory, CMS and requirement blob presence in LC_CODE_SIGNATURE",
        .notTested, signatureProblem ?? "no CodeDirectory in signature", masvs: ["MASVS-RESILIENCE"]
      )
      if let signatureProblem, signatureProblem.hasPrefix("main executable has no") {
        findings.append(
          Finding(
            id: "IOS-SIGN-001", title: "Main executable has no code signature", severity: .low,
            confidence: .medium, status: .potential, category: "code-signing",
            masvs: ["MASVS-RESILIENCE"], location: mainLocation,
            evidence: ["key": "no_signature", "detail": .string(signatureProblem)],
            description:
              "No usable code signature was found. iOS will not run an unsigned app on a normal device.",
            remediation: "Check that the IPA was not stripped or repackaged without re-signing."))
      }
    }
    check(
      "code-signature-validity", "Cryptographic verification of CMS signature and page hashes",
      .notTested, "CMS signature verification not implemented", masvs: ["MASVS-RESILIENCE"])

    // Entitlements embedded in the signature.
    var entitlements: [String: Any]?
    if let xml = signature?.entitlementsXML {
      entitlements = ScanContext.parsePlist(xml) as? [String: Any]
      if entitlements == nil {
        check(
          "entitlements", "Code signature entitlements blob (XML plist)", .notTested,
          "entitlements blob is present but is not a valid dictionary plist", mastg: Self.entMastg)
      }
    } else if signature?.entitlementsDER != nil {
      check(
        "entitlements", "Code signature entitlements blob (DER)", .partial,
        "only the DER entitlements slot is present; DER is not parsed", mastg: Self.entMastg)
    } else {
      check(
        "entitlements", "Code signature entitlements blob (XML plist)", .notTested,
        signature == nil
          ? (signatureProblem ?? "no code signature")
          : "code signature contains no entitlements blob", mastg: Self.entMastg)
    }

    // Provisioning profile.
    let profilePath = "\(context.appRoot)/embedded.mobileprovision"
    var profile: [String: Any]?
    var profilePresent = false
    if context.archive.entry(at: profilePath) != nil {
      profilePresent = true
      if let data = try? context.read(profilePath) {
        profile = Self.parseProfile(data)
      }
      if profile == nil {
        check(
          "provisioning-profile", "embedded.mobileprovision CMS payload (XML plist extraction)",
          .notTested, "profile present but its XML plist could not be extracted or parsed",
          masvs: ["MASVS-RESILIENCE"])
      } else {
        check(
          "provisioning-profile", "embedded.mobileprovision CMS payload (XML plist extraction)",
          .partial, "CMS signature of the provisioning profile is not verified",
          masvs: ["MASVS-RESILIENCE"])
      }
    } else {
      check(
        "provisioning-profile", "embedded.mobileprovision presence", .notApplicable,
        "no embedded.mobileprovision (normal for App Store builds)", masvs: ["MASVS-RESILIENCE"])
    }

    // Distribution type.
    let hasSinf = context.archive.entries.contains {
      $0.path.hasPrefix("\(context.appRoot)/SC_Info/") && $0.path.hasSuffix(".sinf")
    }
    let profileEnts = profile?["Entitlements"] as? [String: Any]
    let taskAllow =
      (entitlements?["get-task-allow"] as? Bool) ?? (profileEnts?["get-task-allow"] as? Bool)
    let (distribution, distEvidence) = Self.infer(
      profile: profile, profilePresent: profilePresent, hasSinf: hasSinf, taskAllow: taskAllow)
    findings.append(
      Finding(
        id: "IOS-SIGN-101", title: "Inferred distribution type: \(distribution.rawValue)",
        severity: .info, confidence: distribution == .unknown ? .low : .medium,
        status: .informational, category: "code-signing", masvs: ["MASVS-RESILIENCE"],
        location: profilePresent ? profilePath : context.appRoot,
        evidence: [
          "key": "distribution", "distribution": .string(distribution.rawValue),
          "basis": .array(distEvidence.map { .string($0) }),
        ],
        description:
          "Distribution type is inferred from SC_Info and embedded.mobileprovision, not verified against a signing certificate.",
        remediation: ""))
    check(
      "distribution-type",
      "SC_Info/*.sinf, embedded.mobileprovision keys (ProvisionsAllDevices, ProvisionedDevices, get-task-allow)",
      distribution == .unknown ? .partial : .completed,
      distribution == .unknown ? "evidence does not identify the distribution type" : nil,
      masvs: ["MASVS-RESILIENCE"])

    if let profile { findings += Self.profileFindings(profile, path: profilePath) }

    if let ents = entitlements {
      findings += Self.entitlementFindings(
        ents, location: mainLocation, distribution: distribution, codeDirectory: cd,
        profile: profile)
      check(
        "entitlements", "Code signature entitlements blob (XML plist)", .completed,
        mastg: Self.entMastg)
    }
    return PluginResult(findings: findings, checks: checks)
  }

  // MARK: - Provisioning profile

  /// A profile is CMS-signed DER wrapping an XML plist; the plist is found by its markers.
  static func parseProfile(_ data: Data) -> [String: Any]? {
    guard let start = data.range(of: Data("<?xml".utf8)),
      let end = data.range(of: Data("</plist>".utf8), in: start.lowerBound..<data.endIndex)
    else { return nil }
    return ScanContext.parsePlist(data[start.lowerBound..<end.upperBound]) as? [String: Any]
  }

  static func infer(
    profile: [String: Any]?, profilePresent: Bool, hasSinf: Bool, taskAllow: Bool?
  ) -> (Distribution, [String]) {
    var basis: [String] = []
    if hasSinf { basis.append("SC_Info/*.sinf present (FairPlay purchase receipt)") }
    guard let profile else {
      if profilePresent {
        basis.append("embedded.mobileprovision present but unreadable")
      } else {
        basis.append("no embedded.mobileprovision")
      }
      if hasSinf && !profilePresent { return (.appStore, basis) }
      return (.unknown, basis)
    }
    basis.append("embedded.mobileprovision present")
    if profile["ProvisionsAllDevices"] as? Bool == true {
      basis.append("ProvisionsAllDevices = true")
      return (.enterprise, basis)
    }
    if let devices = profile["ProvisionedDevices"] as? [Any], !devices.isEmpty {
      basis.append("ProvisionedDevices has \(devices.count) device(s)")
      if taskAllow == true {
        basis.append("get-task-allow = true")
        return (.development, basis)
      }
      basis.append("get-task-allow not true")
      return (.adHoc, basis)
    }
    basis.append("profile lists no devices")
    return (.unknown, basis)
  }

  static func profileFindings(_ profile: [String: Any], path: String) -> [Finding] {
    var ev: [String: JSONValue] = ["key": "profile"]
    if let n = profile["Name"] as? String { ev["name"] = .string(n) }
    if let n = profile["UUID"] as? String { ev["uuid"] = .string(n) }
    if let t = profile["TeamIdentifier"] as? [String] {
      ev["team_identifiers"] = .array(t.map { .string($0) })
    }
    if let d = profile["ProvisionedDevices"] as? [Any] {
      ev["provisioned_device_count"] = .int(d.count)
    }
    ev["cms_signature_verified"] = false
    var expired = false
    if let exp = profile["ExpirationDate"] as? Date {
      ev["expiration_date"] = .string(ISO8601DateFormatter().string(from: exp))
      expired = exp < Date()
      ev["expired"] = .bool(expired)
    }
    return [
      Finding(
        id: "IOS-PROFILE-001",
        title: expired
          ? "Embedded provisioning profile has expired" : "Embedded provisioning profile",
        severity: .info, confidence: .high, status: .informational, category: "code-signing",
        masvs: ["MASVS-RESILIENCE"], location: path, evidence: ev,
        description:
          "Provisioning profile metadata (device UDIDs are not copied into the report). The CMS signature of the profile was not verified.",
        remediation: expired ? "Re-sign the app with a valid profile." : "")
    ]
  }

  // MARK: - Entitlements

  static func strings(_ v: Any?) -> [String] {
    if let s = v as? String { return [s] }
    return (v as? [Any])?.compactMap { $0 as? String } ?? []
  }

  /// Entitlements that App Store apps never carry, or that weaken platform security.
  static func isPrivileged(_ key: String) -> Bool {
    key.hasPrefix("com.apple.private.") || key == "platform-application"
      || key == "task_for_pid-allow" || key.hasPrefix("com.apple.security.cs.")
  }

  static func isSensitiveCapability(_ key: String) -> Bool {
    key.hasPrefix("com.apple.developer.networking.") || key.hasPrefix("com.apple.developer.nfc")
      || key == "com.apple.developer.healthkit" || key == "com.apple.developer.homekit"
      || key == "com.apple.developer.contacts.notes"
  }

  static func entitlementFindings(
    _ ents: [String: Any], location: String, distribution: Distribution,
    codeDirectory: CodeDirectory?, profile: [String: Any]?
  ) -> [Finding] {
    var out: [Finding] = []
    func add(
      _ id: String, _ title: String, _ sev: Severity, _ conf: Confidence, _ status: FindingStatus,
      mastg: [String], key: String, evidence: [String: JSONValue], description: String,
      impact: String = "", remediation: String = "", masvs: [String] = ["MASVS-PLATFORM"]
    ) {
      var ev = evidence
      ev["key"] = .string(key)
      out.append(
        Finding(
          id: id, title: title, severity: sev, confidence: conf, status: status,
          category: "entitlements", masvs: masvs, mastg: mastg, location: location, evidence: ev,
          description: description, impact: impact, remediation: remediation))
    }

    if ents["get-task-allow"] as? Bool == true {
      let dev = distribution == .development
      let store = distribution == .appStore || distribution == .enterprise
      add(
        "IOS-ENT-001", "get-task-allow entitlement is true",
        dev ? .info : (store ? .high : .medium), dev ? .medium : .high,
        dev ? .informational : .confirmed, mastg: ["MASTG-TEST-0261"], key: "get-task-allow",
        evidence: ["value": true, "distribution": .string(distribution.rawValue)],
        description: dev
          ? "get-task-allow is true, which is expected for a development build."
          : "get-task-allow is true in a build that is not a development build, so any debugger can attach to the process.",
        impact: "A debugger can attach, read memory and alter execution at runtime.",
        remediation: "Distribution builds must be signed with get-task-allow = false.",
        masvs: ["MASVS-RESILIENCE"])
    }

    // Team identifier consistency.
    let cdTeam = codeDirectory?.teamIdentifier
    let entTeam = ents["com.apple.developer.team-identifier"] as? String
    let appIDPrefix = (ents["application-identifier"] as? String).flatMap {
      $0.split(separator: ".", maxSplits: 1).first.map(String.init)
    }
    let profileTeams = (profile?["TeamIdentifier"] as? [String]) ?? []
    var mismatches: [String] = []
    if let cdTeam {
      if let entTeam, entTeam != cdTeam {
        mismatches.append("entitlements team-identifier \(entTeam) != CodeDirectory \(cdTeam)")
      }
      if let appIDPrefix, appIDPrefix != cdTeam {
        mismatches.append("application-identifier prefix \(appIDPrefix) != CodeDirectory \(cdTeam)")
      }
      if !profileTeams.isEmpty, !profileTeams.contains(cdTeam) {
        mismatches.append(
          "profile team \(profileTeams.joined(separator: ",")) != CodeDirectory \(cdTeam)")
      }
    }
    if !mismatches.isEmpty {
      add(
        "IOS-ENT-002", "Team identifier mismatch between signature parts", .medium, .medium,
        .potential, mastg: [], key: "team-mismatch",
        evidence: ["mismatches": .array(mismatches.map { .string($0) })],
        description:
          "The team identifier differs between CodeDirectory, entitlements and profile. Legacy app ID prefixes can legitimately differ, but a repackaged or tampered app looks the same.",
        remediation: "Confirm the app was re-signed by the expected team.",
        masvs: ["MASVS-RESILIENCE"])
    }

    let groups = strings(ents["keychain-access-groups"])
    if !groups.isEmpty {
      let wild = groups.filter { $0.contains("*") }
      add(
        "IOS-ENT-003", wild.isEmpty ? "Keychain access groups" : "Wildcard keychain access group",
        wild.isEmpty ? .info : .medium, .high, wild.isEmpty ? .informational : .potential,
        mastg: ["MASTG-TEST-0362"], key: "keychain-access-groups",
        evidence: ["groups": .array(groups.map { .string($0) })],
        description: wild.isEmpty
          ? "The app shares keychain items with these groups."
          : "A wildcard keychain group lets the app read items of every app in the team that shares the prefix.",
        impact: "Shared groups widen who can read stored credentials.",
        remediation: "Use explicit groups and share only with apps that need the item.",
        masvs: ["MASVS-STORAGE"])
    }

    let appGroups = strings(ents["com.apple.security.application-groups"])
    if !appGroups.isEmpty {
      add(
        "IOS-ENT-004", "App group containers", .info, .high, .informational,
        mastg: ["MASTG-TEST-0388"], key: "application-groups",
        evidence: ["groups": .array(appGroups.map { .string($0) })],
        description:
          "Files in app group containers are readable by every app and extension in the group.",
        remediation: "Needs review: do not store sensitive data unprotected in shared containers.",
        masvs: ["MASVS-STORAGE"])
    }

    let domains = strings(ents["com.apple.developer.associated-domains"])
    if !domains.isEmpty {
      let applinks = domains.filter { $0.hasPrefix("applinks:") }
      let wild = domains.filter { $0.contains("*.") }
      add(
        "IOS-ENT-005", "Associated domains", wild.isEmpty ? .info : .low, .high,
        wild.isEmpty ? .informational : .potential,
        mastg: applinks.isEmpty ? [] : ["MASTG-TEST-0395"], key: "associated-domains",
        evidence: [
          "domains": .array(domains.map { .string($0) }),
          "wildcard_domains": .array(wild.map { .string($0) }),
        ],
        description:
          "The app is associated with these domains (Universal Links / shared credentials)."
          + (wild.isEmpty
            ? ""
            : " Wildcard domains match every subdomain, including ones the owner may not control."),
        remediation: "Needs review: validate every Universal Link input; prefer explicit hosts.")
    }

    if let aps = ents["aps-environment"] as? String, aps == "development",
      distribution == .appStore || distribution == .enterprise
    {
      add(
        "IOS-ENT-006", "Push environment is development in a distribution build", .low, .medium,
        .confirmed, mastg: [], key: "aps-environment", evidence: ["value": .string(aps)],
        description:
          "aps-environment is development although the build looks like a store/enterprise build, so production push will not work and the build may have been signed incorrectly.",
        remediation: "Sign release builds with the production push entitlement.",
        masvs: ["MASVS-RESILIENCE"])
    }

    let icloud = ents.keys.filter {
      $0.hasPrefix("com.apple.developer.icloud-") || $0.hasPrefix("com.apple.developer.ubiquity-")
    }.sorted()
    if !icloud.isEmpty {
      add(
        "IOS-ENT-007", "iCloud entitlements", .info, .high, .informational, mastg: [],
        key: "icloud", evidence: ["entitlements": .array(icloud.map { .string($0) })],
        description: "The app can sync data through iCloud containers or key-value storage.",
        remediation: "Needs review: confirm sensitive data is not synced unintentionally.",
        masvs: ["MASVS-STORAGE"])
    }

    let privileged = ents.keys.filter(isPrivileged).sorted()
    if !privileged.isEmpty {
      add(
        "IOS-ENT-008", "Privileged or private entitlements present", .high, .medium, .potential,
        mastg: ["MASTG-TEST-0362"], key: "privileged",
        evidence: ["entitlements": .array(privileged.map { .string($0) })],
        description:
          "Private, platform-level or hardened-runtime-weakening entitlements are not granted to App Store apps. Their presence points to a non-standard signing context.",
        impact: "These entitlements bypass sandbox or platform restrictions.",
        remediation: "Remove entitlements the app does not strictly need.",
        masvs: ["MASVS-PRIVACY"])
    }
    let capabilities = ents.keys.filter(isSensitiveCapability).sorted()
    if !capabilities.isEmpty {
      add(
        "IOS-ENT-009", "Sensitive capability entitlements", .info, .high, .informational,
        mastg: ["MASTG-TEST-0362"], key: "capabilities",
        evidence: ["entitlements": .array(capabilities.map { .string($0) })],
        description: "The app is entitled to access sensitive device capabilities.",
        remediation: "Needs review: each capability must be justified by app functionality.",
        masvs: ["MASVS-PRIVACY"])
    }

    // Binary entitlements must be granted by the profile.
    if let allowed = profile?["Entitlements"] as? [String: Any] {
      var excess: [String] = []
      for (key, value) in ents.sorted(by: { $0.key < $1.key }) {
        guard let granted = allowed[key] else {
          excess.append(key)
          continue
        }
        if let b = value as? Bool, b, granted as? Bool != true {
          excess.append(key)
          continue
        }
        let wanted = strings(value)
        let grants = strings(granted)
        if wanted.isEmpty || grants.contains("*") { continue }
        let missing = wanted.filter { w in
          !grants.contains { g in g == w || (g.hasSuffix("*") && w.hasPrefix(g.dropLast())) }
        }
        if !missing.isEmpty { excess.append(key) }
      }
      if !excess.isEmpty {
        add(
          "IOS-ENT-010", "Binary entitlements not granted by the provisioning profile", .medium,
          .medium, .potential, mastg: ["MASTG-TEST-0362"], key: "profile-mismatch",
          evidence: ["entitlements": .array(excess.map { .string($0) })],
          description:
            "These binary entitlements are not allowed by the embedded profile. iOS would refuse to launch such an app unless the profile was swapped, so the app may be repackaged.",
          remediation: "Re-sign with a profile that grants the entitlements.",
          masvs: ["MASVS-RESILIENCE"])
      }
    }
    return out
  }
}
