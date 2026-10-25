import Foundation

/// Imported-symbol groups. Matching is on the Mach-O symbol table (undefined external symbols),
/// never on string search, so a mention in data does not count. A symbol import proves linkage,
/// not that the call is reachable or misused, hence most groups are `potential`.
struct ImportRule {
  var id: String
  var title: String
  var symbols: Set<String>
  var severity: Severity
  var confidence: Confidence
  var status: FindingStatus
  var category: String
  var masvs: [String]
  var mastg: [String]
  var description: String
  var impact: String
  var remediation: String
}

enum MachOAPIRules {
  static let all: [ImportRule] = [
    ImportRule(
      id: "IOS-API-001", title: "Unbounded C string functions imported",
      symbols: ["_strcpy", "_strcat", "_sprintf", "_vsprintf", "_gets", "_scanf", "_sscanf"],
      severity: .low, confidence: .medium, status: .potential, category: "memory-safety",
      masvs: ["MASVS-CODE"], mastg: [],
      description:
        "The binary imports C functions that do not bound the destination buffer. Linkage alone does not prove an overflow.",
      impact: "Unchecked copies of attacker-influenced data can corrupt memory.",
      remediation:
        "Use bounded variants (strlcpy, snprintf) or Swift/Foundation strings; review call sites."),
    ImportRule(
      id: "IOS-API-002", title: "Non-cryptographic random number APIs imported",
      symbols: [
        "_rand", "_srand", "_random", "_srandom", "_drand48", "_lrand48", "_arc4random_stir",
      ],
      severity: .low, confidence: .medium, status: .potential, category: "cryptography",
      masvs: ["MASVS-CRYPTO"], mastg: ["MASTG-TEST-0311"],
      description:
        "rand/random-family functions are predictable. Whether they feed security-relevant values needs code review.",
      impact: "Tokens, nonces or keys derived from them can be guessed.",
      remediation:
        "Use SecRandomCopyBytes or SystemRandomNumberGenerator for anything security relevant."),
    ImportRule(
      id: "IOS-API-003", title: "Broken hash functions imported (MD5/SHA-1)",
      symbols: [
        "_CC_MD5", "_CC_MD5_Init", "_CC_MD5_Update", "_CC_MD5_Final", "_CC_SHA1", "_CC_SHA1_Init",
        "_CC_SHA1_Update", "_CC_SHA1_Final",
      ],
      severity: .low, confidence: .medium, status: .potential, category: "cryptography",
      masvs: ["MASVS-CRYPTO"], mastg: ["MASTG-TEST-0211"],
      description:
        "CommonCrypto MD5/SHA-1 is linked. Both are fine for non-security checksums but broken for integrity or signatures. Swift CryptoKit Insecure.MD5/SHA1 is not visible here.",
      impact: "Collision attacks undermine integrity checks and signatures built on these hashes.",
      remediation: "Use SHA-256 or stronger for security purposes."),
    ImportRule(
      id: "IOS-API-004", title: "Broken symmetric cipher constants imported",
      symbols: ["_kCCAlgorithmDES", "_kCCAlgorithm3DES", "_kCCAlgorithmRC4", "_kCCAlgorithmRC2"],
      severity: .medium, confidence: .medium, status: .potential, category: "cryptography",
      masvs: ["MASVS-CRYPTO"], mastg: ["MASTG-TEST-0210"],
      description: "The binary links symbols naming DES, 3DES, RC4 or RC2.",
      impact: "These ciphers are broken or have too small a key/block size.",
      remediation: "Use AES-GCM or ChaCha20-Poly1305."),
    ImportRule(
      id: "IOS-API-005", title: "Deprecated UIWebView referenced",
      symbols: ["_OBJC_CLASS_$_UIWebView"],
      severity: .medium, confidence: .high, status: .confirmed, category: "platform-interaction",
      masvs: ["MASVS-PLATFORM"], mastg: ["MASTG-TEST-0331"],
      description:
        "The binary links the UIWebView class. UIWebView is deprecated, lacks process isolation and is rejected by App Store review.",
      impact: "Web content runs in the app process with weaker isolation than WKWebView.",
      remediation: "Migrate to WKWebView."),
    ImportRule(
      id: "IOS-API-006", title: "UIPasteboard referenced",
      symbols: ["_OBJC_CLASS_$_UIPasteboard"],
      severity: .info, confidence: .high, status: .informational, category: "platform-interaction",
      masvs: ["MASVS-PLATFORM"], mastg: ["MASTG-TEST-0276"],
      description:
        "The app uses the pasteboard API. The general pasteboard is readable by other apps.",
      impact: "Sensitive values copied to the general pasteboard can leak to other apps.",
      remediation:
        "Needs review: avoid placing secrets on the general pasteboard or set expiry/local-only options."
    ),
    ImportRule(
      id: "IOS-API-007", title: "Debugger or jailbreak detection API indicators",
      symbols: ["_ptrace", "_sysctl", "_getppid", "_dlopen"],
      severity: .info, confidence: .low, status: .informational, category: "resilience",
      masvs: ["MASVS-RESILIENCE"], mastg: ["MASTG-TEST-0240", "MASTG-TEST-0401"],
      description:
        "These APIs are commonly used for anti-debugging or environment checks but also have many benign uses. Indicator only.",
      impact: "None by itself; shows the app may implement runtime resilience controls.",
      remediation: "Needs review: confirm what the app actually checks."),
    ImportRule(
      id: "IOS-API-008", title: "System logging APIs referenced",
      symbols: ["_NSLog", "_os_log_impl", "_os_log_create", "_os_log_type_enabled"],
      severity: .info, confidence: .high, status: .informational, category: "data-storage",
      masvs: ["MASVS-STORAGE"], mastg: ["MASTG-TEST-0297"],
      description: "The app logs through NSLog or os_log. Log content is not visible statically.",
      impact:
        "Sensitive values written to logs can be read by anyone with device access or a sysdiagnose.",
      remediation:
        "Needs review: make sure no secrets or personal data are logged; use private formatting."),
    ImportRule(
      id: "IOS-API-009", title: "Local authentication (LAContext) referenced",
      symbols: ["_OBJC_CLASS_$_LAContext"],
      severity: .info, confidence: .high, status: .informational, category: "authentication",
      masvs: ["MASVS-AUTH"], mastg: ["MASTG-TEST-0266", "MASTG-TEST-0268"],
      description:
        "The app uses LocalAuthentication. LAContext boolean results can be bypassed on jailbroken devices unless tied to Keychain access control.",
      impact: "Event-bound biometrics without a Keychain-bound secret are weaker.",
      remediation:
        "Needs review: bind secrets to SecAccessControl with biometry and avoid password fallback where unwanted."
    ),
  ]

  /// Library path fragments (lowercased) of networking stacks.
  static let networkLibraryFragments = [
    "/cfnetwork.framework/", "/network.framework/", "libboringssl", "openssl", "libssl",
    "libcrypto", "libcurl",
  ]
}
