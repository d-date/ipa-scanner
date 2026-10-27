import Foundation

struct SecretCandidate {
  var value: String
  var text: NSString
  var range: NSRange
  var inBinary: Bool
}

/// Adjusts a match. Returning nil from a validator drops the match.
struct SecretVerdict {
  var severity: Severity?
  var confidence: Confidence?
  var status: FindingStatus?
  var extra: [String: JSONValue] = [:]
  /// Replaces the matched value for masking/fingerprinting (e.g. a stable id inside a JSON key).
  var value: String?
}

/// NSRegularExpression is immutable and thread-safe, so sharing it is safe.
struct SecretRule: @unchecked Sendable {
  var name: String
  var findingID: String
  var title: String
  var regex: NSRegularExpression
  /// ASCII literals of which every match contains at least one. Text that contains none is
  /// skipped without running the regex (the regex dominates scan time on large binaries).
  var anchors: [String]
  var anchorsIgnoreCase = false
  /// Capture group holding the secret value (0 = whole match).
  var group: Int = 0
  var severity: Severity
  var confidence: Confidence
  var status: FindingStatus
  var masvs: [String] = ["MASVS-STORAGE", "MASVS-CRYPTO"]
  /// Public identifiers (Firebase URL) are shown as is; credentials are masked.
  var credential: Bool = true
  var description: String
  var impact: String
  var remediation: String
  var validate: (@Sendable (SecretCandidate) -> SecretVerdict?)?
}

enum SecretRules {
  private static func rx(_ pattern: String, _ options: NSRegularExpression.Options = [])
    -> NSRegularExpression
  {
    do { return try NSRegularExpression(pattern: pattern, options: options) } catch {
      preconditionFailure("invalid built-in secret pattern \(pattern): \(error)")
    }
  }

  static let placeholderMarkers = [
    "example", "changeme", "your_", "your-", "xxxx", "<", "${", "{{", "placeholder", "dummy",
    "todo", "sample", "redacted", "insert",
  ]

  static func shannonEntropy(_ s: String) -> Double {
    var counts: [Character: Int] = [:]
    for c in s { counts[c, default: 0] += 1 }
    let n = Double(s.count)
    guard n > 0 else { return 0 }
    return -counts.values.reduce(0.0) { $0 + (Double($1) / n) * log2(Double($1) / n) }
  }

  static func isPlaceholder(_ value: String) -> Bool {
    let l = value.lowercased()
    return placeholderMarkers.contains { l.contains($0) }
  }

  private static let awsSecretLike = rx("(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])")

  /// Decodes the JWT header; nil if it is not JSON with an "alg" member.
  static func jwtAlgorithm(_ token: String) -> String? {
    guard let header = token.split(separator: ".", omittingEmptySubsequences: false).first else {
      return nil
    }
    var b64 = header.replacingOccurrences(of: "-", with: "+").replacingOccurrences(
      of: "_", with: "/")
    b64 += String(repeating: "=", count: (4 - b64.count % 4) % 4)
    guard let data = Data(base64Encoded: b64),
      let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
      let alg = obj["alg"] as? String
    else { return nil }
    return alg
  }

  static let all: [SecretRule] = [
    SecretRule(
      name: "pem-private-key", findingID: "IOS-SECRET-001",
      title: "Private key embedded in the app",
      regex: rx(
        "-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----(?:.{0,16384}?-----END (?:[A-Z]+ )*PRIVATE KEY-----)?",
        .dotMatchesLineSeparators),
      anchors: ["-----BEGIN "],
      severity: .high, confidence: .high, status: .confirmed,
      description: "A PEM encoded private key is stored in the app package.",
      impact:
        "Anyone who downloads the app can extract the key and impersonate the service or decrypt data protected with it.",
      remediation:
        "Remove the key from the app, rotate it, and keep private keys on a server or in the Keychain/Secure Enclave.",
      validate: { c in
        // OpenSSL-style libraries carry bare "BEGIN ... PRIVATE KEY" header strings without key material.
        let hasBody = c.value.contains("-----END")
        return SecretVerdict(
          severity: hasBody ? nil : .low, confidence: hasBody ? nil : .low,
          status: hasBody ? nil : .potential, extra: ["has_key_body": .bool(hasBody)])
      }),
    SecretRule(
      name: "aws-access-key-id", findingID: "IOS-SECRET-002", title: "AWS access key ID",
      regex: rx("\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b"),
      anchors: ["AKIA", "ASIA"],
      severity: .medium, confidence: .medium, status: .potential,
      description: "A string shaped like an AWS access key ID is present.",
      impact: "Together with its secret key it grants AWS API access with the key's permissions.",
      remediation:
        "Use short-lived credentials from Cognito or a backend; revoke and rotate this key.",
      validate: { c in
        let lo = max(0, c.range.location - 200)
        let hi = min(c.text.length, c.range.location + c.range.length + 200)
        let window = c.text.substring(with: NSRange(location: lo, length: hi - lo))
        guard window.lowercased().contains("secret") else { return SecretVerdict() }
        let whole = NSRange(location: 0, length: NSString(string: window).length)
        if let m = awsSecretLike.firstMatch(in: window, range: whole),
          let r = Range(m.range, in: window)
        {
          let paired = String(window[r])
          return SecretVerdict(
            severity: .high, confidence: .high, status: .confirmed,
            extra: [
              "paired_secret_masked": .string(SecretMask.mask(paired)),
              "paired_secret_fingerprint": .string(SecretMask.fingerprint(paired)),
            ])
        }
        return SecretVerdict()
      }),
    SecretRule(
      name: "gcp-service-account", findingID: "IOS-SECRET-003",
      title: "Google Cloud service account credentials",
      regex: rx("\"type\"\\s*:\\s*\"service_account\""),
      anchors: ["service_account"],
      severity: .high, confidence: .high, status: .confirmed,
      description: "A Google Cloud service account JSON with a private key is present.",
      impact: "The key authenticates as the service account to Google Cloud APIs.",
      remediation: "Delete the key, create a new one, and never ship service account keys in apps.",
      validate: { c in
        let s = c.text.substring(from: 0)
        guard s.contains("\"private_key\"") else { return nil }
        // private_key_id is a stable, non-secret handle for the fingerprint.
        let idRx = rx("\"private_key_id\"\\s*:\\s*\"([0-9a-fA-F]{16,})\"")
        if let m = idRx.firstMatch(in: s, range: NSRange(location: 0, length: c.text.length)),
          m.numberOfRanges > 1
        {
          return SecretVerdict(value: c.text.substring(with: m.range(at: 1)))
        }
        return SecretVerdict()
      }),
    SecretRule(
      name: "google-api-key", findingID: "IOS-SECRET-004", title: "Google API key",
      regex: rx("AIza[0-9A-Za-z_\\-]{35}"),
      anchors: ["AIza"],
      severity: .info, confidence: .high, status: .informational,
      description:
        "A Google API key is present. Firebase and Maps keys are designed to be embedded in clients; they identify the project and are not secrets by themselves.",
      impact: "Unrestricted keys can be used by others to consume quota or call enabled APIs.",
      remediation:
        "Check the key's API and iOS bundle ID restrictions in Google Cloud and review Firebase security rules."
    ),
    SecretRule(
      name: "firebase-database-url", findingID: "IOS-SECRET-006",
      title: "Firebase Realtime Database URL",
      regex: rx("https://[a-z0-9-]+(?:\\.[a-z0-9-]+)?\\.firebaseio\\.com", .caseInsensitive),
      anchors: ["firebaseio"], anchorsIgnoreCase: true,
      severity: .info, confidence: .high, status: .informational, credential: false,
      description: "The app references a Firebase Realtime Database.",
      impact: "World-readable or writable security rules expose all data in the database.",
      remediation: "Needs review: verify the database rules deny unauthenticated access."),
    SecretRule(
      name: "stripe-secret-key", findingID: "IOS-SECRET-007", title: "Stripe live secret key",
      regex: rx("\\bsk_live_[0-9A-Za-z]{16,}"),
      anchors: ["sk_live_"],
      severity: .high, confidence: .high, status: .confirmed,
      description: "A Stripe live secret key is present.",
      impact: "Full access to the Stripe account's API, including refunds and customer data.",
      remediation: "Roll the key immediately; use secret keys only on a server."),
    SecretRule(
      name: "stripe-restricted-key", findingID: "IOS-SECRET-008",
      title: "Stripe live restricted key",
      regex: rx("\\brk_live_[0-9A-Za-z]{16,}"),
      anchors: ["rk_live_"],
      severity: .medium, confidence: .high, status: .confirmed,
      description: "A Stripe live restricted key is present.",
      impact: "Access limited to the permissions granted to the restricted key.",
      remediation: "Roll the key and keep restricted keys on a server."),
    SecretRule(
      name: "stripe-publishable-key", findingID: "IOS-SECRET-009",
      title: "Stripe live publishable key",
      regex: rx("\\bpk_live_[0-9A-Za-z]{16,}"),
      anchors: ["pk_live_"],
      severity: .info, confidence: .high, status: .informational,
      description:
        "A Stripe publishable key is present; these are meant to be embedded in clients.",
      impact: "None by itself.", remediation: "No action unless the key was meant to stay private."),
    SecretRule(
      name: "github-token", findingID: "IOS-SECRET-010", title: "GitHub token",
      regex: rx("\\bgh[pousr]_[A-Za-z0-9]{36}\\b"),
      anchors: ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"],
      severity: .high, confidence: .high, status: .confirmed,
      description: "A GitHub personal access, OAuth or app token is present.",
      impact: "Grants repository or API access with the token's scopes.",
      remediation: "Revoke the token and remove it from the build."),
    SecretRule(
      name: "slack-token", findingID: "IOS-SECRET-011", title: "Slack token",
      regex: rx("\\bxox[baprs]-[A-Za-z0-9-]{10,}"),
      anchors: ["xox"],
      severity: .high, confidence: .high, status: .confirmed,
      description: "A Slack API token is present.",
      impact: "Grants access to Slack workspace data and actions with the token's scopes.",
      remediation: "Revoke the token and remove it from the build."),
    SecretRule(
      name: "jwt", findingID: "IOS-SECRET-012", title: "JSON Web Token embedded",
      regex: rx("\\beyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]*"),
      anchors: ["eyJ"],
      severity: .medium, confidence: .medium, status: .potential,
      description: "A JWT is present. It may be a long-lived credential or a harmless sample.",
      impact: "A valid token can be replayed against the API it was issued for.",
      remediation:
        "Needs review: determine what the token grants and whether it is still valid; do not embed tokens.",
      validate: { c in
        guard let alg = jwtAlgorithm(c.value) else { return nil }
        var extra: [String: JSONValue] = ["alg": .string(alg)]
        if alg.lowercased() == "none" { extra["note"] = "alg none: token is unsigned" }
        return SecretVerdict(extra: extra)
      }),
    SecretRule(
      name: "generic-credential-assignment", findingID: "IOS-SECRET-013",
      title: "Hardcoded password or secret value",
      regex: rx(
        "(?:^|[^A-Za-z0-9])[A-Za-z0-9_.-]*(?:password|passwd|api_?secret|client_?secret|secret)[\"']?\\s*[:=]\\s*[\"']([^\"'\\x00-\\x1f]{8,})[\"']",
        [.caseInsensitive, .anchorsMatchLines]),
      anchors: ["passw", "secret"], anchorsIgnoreCase: true,
      group: 1, severity: .medium, confidence: .medium, status: .potential,
      description:
        "A value is assigned to a name containing password/secret. Heuristic: high-entropy values without placeholder text.",
      impact: "A real credential can be read by anyone with the app package.",
      remediation: "Move secrets to a backend or the Keychain; rotate any exposed credential.",
      validate: { c in
        let v = c.value
        if v.contains(where: \.isWhitespace) || isPlaceholder(v) || v.contains("%") { return nil }
        let e = shannonEntropy(v)
        guard e >= 3.0 else { return nil }
        return SecretVerdict(
          confidence: c.inBinary ? .low : .medium,
          extra: ["entropy": .double((e * 100).rounded() / 100)])
      }),
  ]
}
