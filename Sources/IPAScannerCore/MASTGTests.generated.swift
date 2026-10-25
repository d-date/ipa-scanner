// Generated from OWASP/mastg@2eb0f709 (2026-10-24) tests-beta/ios: id, MASVS category, title, `type` front matter.
// Regenerate with scripts/generate-mastg-catalog.sh; do not edit by hand.
extension MASVSCatalog {
  public static let iosTests: [MASTGTest] = [
    .init(
      id: "MASTG-TEST-0266", category: "MASVS-AUTH",
      title: "References to APIs for Event-Bound Biometric Authentication",
      types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0267", category: "MASVS-AUTH",
      title: "Runtime Use Of Event-Bound Biometric Authentication", types: ["dynamic", "hooks"]),
    .init(
      id: "MASTG-TEST-0268", category: "MASVS-AUTH",
      title: "References to APIs Allowing Fallback to Non-Biometric Authentication",
      types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0269", category: "MASVS-AUTH",
      title: "Runtime Use Of APIs Allowing Fallback to Non-Biometric Authentication",
      types: ["dynamic", "hooks"]),
    .init(
      id: "MASTG-TEST-0270", category: "MASVS-AUTH",
      title: "References to APIs Detecting Biometric Enrollment Changes", types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0271", category: "MASVS-AUTH",
      title: "Runtime Use Of APIs Detecting Biometric Enrollment Changes",
      types: ["dynamic", "hooks"]),
    .init(
      id: "MASTG-TEST-0228", category: "MASVS-CODE",
      title: "Position Independent Code (PIC) not Enabled", types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0229", category: "MASVS-CODE", title: "Stack Canaries Not enabled",
      types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0230", category: "MASVS-CODE",
      title: "Automatic Reference Counting (ARC) not enabled", types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0273", category: "MASVS-CODE",
      title:
        "Identify Dependencies with Known Vulnerabilities by Scanning Dependency Managers Artifacts",
      types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0275", category: "MASVS-CODE",
      title: "Dependencies with Known Vulnerabilities in the App's SBOM",
      types: ["static", "developer"]),
    .init(
      id: "MASTG-TEST-0383", category: "MASVS-CODE", title: "References to Enforced Updating APIs",
      types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0384", category: "MASVS-CODE", title: "Runtime Use of Enforced Updating APIs",
      types: ["dynamic", "network", "hooks", "manual"]),
    .init(
      id: "MASTG-TEST-0386", category: "MASVS-CODE",
      title: "References to Object Deserialization of Untrusted Data",
      types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0209", category: "MASVS-CRYPTO", title: "Insufficient Key Sizes",
      types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0210", category: "MASVS-CRYPTO",
      title: "Broken Symmetric Encryption Algorithms", types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0211", category: "MASVS-CRYPTO", title: "Broken Hashing Algorithms",
      types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0213", category: "MASVS-CRYPTO",
      title: "Use of Hardcoded Cryptographic Keys in Code", types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0214", category: "MASVS-CRYPTO",
      title: "Hardcoded Cryptographic Keys in Files", types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0311", category: "MASVS-CRYPTO", title: "Insecure Random API Usage",
      types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0317", category: "MASVS-CRYPTO", title: "Broken Symmetric Encryption Modes",
      types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0349", category: "MASVS-CRYPTO", title: "Runtime Use of Insecure Random APIs",
      types: ["dynamic", "hooks", "manual"]),
    .init(
      id: "MASTG-TEST-0321", category: "MASVS-NETWORK", title: "Hardcoded HTTP URLs",
      types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0322", category: "MASVS-NETWORK",
      title: "App Transport Security Configurations Allowing Cleartext Traffic",
      types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0323", category: "MASVS-NETWORK",
      title: "Uses of Low-Level Networking APIs for Cleartext Traffic",
      types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0342", category: "MASVS-NETWORK",
      title: "References to Weak ATS TLS Policy Exceptions in Info.plist",
      types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0343", category: "MASVS-NETWORK",
      title: "URLSession TLS Protocol Configuration", types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0344", category: "MASVS-NETWORK",
      title: "Network.framework TLS Protocol Configuration", types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0345", category: "MASVS-NETWORK",
      title: "Embedded or Third-party TLS Stack Configuration", types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0348", category: "MASVS-NETWORK",
      title: "Insecure TLS Protocols in Network Traffic", types: ["dynamic", "network"]),
    .init(
      id: "MASTG-TEST-0385", category: "MASVS-NETWORK", title: "Missing Certificate Pinning in ATS",
      types: ["static"]),
    .init(
      id: "MASTG-TEST-0396", category: "MASVS-NETWORK",
      title: "References to URLSessionDelegate Bypassing Certificate Validation",
      types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0397", category: "MASVS-NETWORK",
      title: "References to WKNavigationDelegate Bypassing Certificate Validation",
      types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0276", category: "MASVS-PLATFORM", title: "Use of the iOS General Pasteboard",
      types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0277", category: "MASVS-PLATFORM",
      title: "Sensitive Data in the iOS General Pasteboard at Runtime", types: ["dynamic", "hooks"]),
    .init(
      id: "MASTG-TEST-0278", category: "MASVS-PLATFORM",
      title: "Pasteboard Contents Not Cleared After Use", types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0279", category: "MASVS-PLATFORM", title: "Pasteboard Contents Not Expiring",
      types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0280", category: "MASVS-PLATFORM",
      title: "Pasteboard Contents Not Restricted to Local Device", types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0290", category: "MASVS-PLATFORM",
      title:
        "Runtime Verification of Sensitive Content Exposure in Screenshots During App Backgrounding",
      types: ["dynamic", "filesystem"]),
    .init(
      id: "MASTG-TEST-0331", category: "MASVS-PLATFORM", title: "Use of Deprecated WebView APIs",
      types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0332", category: "MASVS-PLATFORM",
      title: "Attacker-Controlled URI in WebViews", types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0333", category: "MASVS-PLATFORM",
      title: "Overly Broad File Read Access in WebViews", types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0335", category: "MASVS-PLATFORM",
      title: "WebView File Origin Access Relaxed by Configuration",
      types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0336", category: "MASVS-PLATFORM",
      title: "Runtime Setting of Relaxed WebView File Origin Policies",
      types: ["dynamic", "hooks", "manual"]),
    .init(
      id: "MASTG-TEST-0346", category: "MASVS-PLATFORM",
      title: "References to APIs Hiding Sensitive Data in Text Input Fields",
      types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0347", category: "MASVS-PLATFORM",
      title: "Runtime Use of APIs Hiding Sensitive Data in Text Input Fields",
      types: ["dynamic", "hooks"]),
    .init(
      id: "MASTG-TEST-0370", category: "MASVS-PLATFORM",
      title: "Missing Input Validation in Custom URL Scheme Handlers", types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0371", category: "MASVS-PLATFORM",
      title: "Missing Source Validation in Custom URL Scheme Handlers", types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0376", category: "MASVS-PLATFORM",
      title: "References to Native Bridge APIs in WebViews", types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0377", category: "MASVS-PLATFORM",
      title: "References to `evaluateJavaScript` Used as Bridge Reply in `WKScriptMessageHandler`",
      types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0378", category: "MASVS-PLATFORM",
      title: "References to Password Fields in WebView-Loaded HTML",
      types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0379", category: "MASVS-PLATFORM",
      title: "References to `evaluateJavaScript` Without Content World Isolation",
      types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0380", category: "MASVS-PLATFORM",
      title: "References to `evaluateJavaScript` Writing Sensitive Data into WebView DOM",
      types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0389", category: "MASVS-PLATFORM",
      title: "References to the App-Wide Restriction of Custom Keyboards",
      types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0390", category: "MASVS-PLATFORM",
      title: "Full Access Requested by a Custom Keyboard Extension",
      types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0395", category: "MASVS-PLATFORM",
      title: "Missing Input Validation in Universal Link Handlers",
      types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0281", category: "MASVS-PRIVACY", title: "Undeclared Known Tracking Domains",
      types: ["static", "dynamic"]),
    .init(
      id: "MASTG-TEST-0360", category: "MASVS-PRIVACY",
      title: "Purpose String Accuracy for Reachable Protected Resource Access",
      types: ["static", "config", "manual"]),
    .init(
      id: "MASTG-TEST-0361", category: "MASVS-PRIVACY",
      title: "Runtime Use of Protected Resource APIs Without Accurate Purpose Strings",
      types: ["dynamic", "hooks", "manual"]),
    .init(
      id: "MASTG-TEST-0362", category: "MASVS-PRIVACY",
      title: "Entitlements for Unjustified Capability Exposure",
      types: ["static", "package", "manual"]),
    .init(
      id: "MASTG-TEST-0363", category: "MASVS-PRIVACY",
      title: "Runtime Use of Entitlement-Backed APIs for Unjustified Capability Exposure",
      types: ["dynamic", "hooks", "manual"]),
    .init(
      id: "MASTG-TEST-0219", category: "MASVS-RESILIENCE", title: "Testing for Debugging Symbols",
      types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0220", category: "MASVS-RESILIENCE",
      title: "Usage of Outdated Code Signature Format", types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0240", category: "MASVS-RESILIENCE", title: "Jailbreak Detection in Code",
      types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0241", category: "MASVS-RESILIENCE",
      title: "Runtime Use of Jailbreak Detection Techniques", types: ["dynamic", "hooks"]),
    .init(
      id: "MASTG-TEST-0246", category: "MASVS-RESILIENCE",
      title: "Runtime Use of Secure Screen Lock Detection APIs", types: ["dynamic", "hooks"]),
    .init(
      id: "MASTG-TEST-0248", category: "MASVS-RESILIENCE",
      title: "References to APIs for Detecting Secure Screen Lock", types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0261", category: "MASVS-RESILIENCE",
      title: "Debuggable Entitlement Enabled in the entitlements.plist", types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0354", category: "MASVS-RESILIENCE",
      title: "Runtime Use of Hook Detection Techniques", types: ["dynamic", "hooks"]),
    .init(
      id: "MASTG-TEST-0358", category: "MASVS-RESILIENCE",
      title: "Implementation Details Exposure Through Logging APIs", types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0359", category: "MASVS-RESILIENCE",
      title: "Implementation Details Exposure in Logs", types: ["dynamic", "logs"]),
    .init(
      id: "MASTG-TEST-0367", category: "MASVS-RESILIENCE",
      title: "Runtime Use of Virtual Device Detection Techniques", types: ["dynamic"]),
    .init(
      id: "MASTG-TEST-0387", category: "MASVS-RESILIENCE",
      title: "References to Storage Integrity Check APIs", types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0391", category: "MASVS-RESILIENCE",
      title: "Insufficient Obfuscation of Security-Relevant Native Code",
      types: ["static", "package", "manual"]),
    .init(
      id: "MASTG-TEST-0401", category: "MASVS-RESILIENCE",
      title: "References to Debugging Detection APIs", types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0402", category: "MASVS-RESILIENCE",
      title: "Runtime Use of Debugging Detection APIs", types: ["dynamic", "hooks", "manual"]),
    .init(
      id: "MASTG-TEST-0215", category: "MASVS-STORAGE",
      title: "Sensitive Data Not Marked For Backup Exclusion", types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0296", category: "MASVS-STORAGE", title: "Sensitive Data Exposure in Logs",
      types: ["dynamic", "logs"]),
    .init(
      id: "MASTG-TEST-0297", category: "MASVS-STORAGE",
      title: "Sensitive Data Exposure Through Logging APIs", types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0298", category: "MASVS-STORAGE",
      title: "Runtime Monitoring of Files Eligible for Backup", types: ["dynamic", "hooks"]),
    .init(
      id: "MASTG-TEST-0299", category: "MASVS-STORAGE",
      title: "Data Protection Classes for Files in Private Storage",
      types: ["dynamic", "filesystem"]),
    .init(
      id: "MASTG-TEST-0300", category: "MASVS-STORAGE",
      title: "References to APIs for Storing Unencrypted Data in Private Storage",
      types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0301", category: "MASVS-STORAGE",
      title: "Runtime Use of APIs for Storing Unencrypted Data in Private Storage",
      types: ["dynamic", "hooks"]),
    .init(
      id: "MASTG-TEST-0302", category: "MASVS-STORAGE",
      title: "Sensitive Data Unencrypted in Private Storage Files",
      types: ["dynamic", "filesystem"]),
    .init(
      id: "MASTG-TEST-0303", category: "MASVS-STORAGE",
      title: "References to APIs for Storing Unencrypted Data in Shared Storage",
      types: ["static", "code"]),
    .init(
      id: "MASTG-TEST-0313", category: "MASVS-STORAGE",
      title: "References to APIs for Preventing Keyboard Caching of Text Fields",
      types: ["static", "code", "manual"]),
    .init(
      id: "MASTG-TEST-0314", category: "MASVS-STORAGE",
      title: "Runtime Monitoring of Text Fields Eligible for Keyboard Caching",
      types: ["dynamic", "hooks"]),
    .init(
      id: "MASTG-TEST-0388", category: "MASVS-STORAGE",
      title: "References to Sensitive Data Stored Unprotected in Shared App Group Containers",
      types: ["static", "code", "manual"]),
  ]
}
