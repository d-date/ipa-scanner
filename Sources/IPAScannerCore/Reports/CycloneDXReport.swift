import CycloneDXKit
import Foundation

extension ScanReport {
  public func cycloneDXBOM() -> BOM {
    let appRef = "app:\(app.bundleID ?? app.path)"
    var props = [Property(name: "ipa-scanner:ipa_sha256", value: source.sha256)]
    if let id = app.bundleID {
      props.append(Property(name: "ipa-scanner:bundle_identifier", value: id))
    }
    let appComponent = CycloneDXKit.Component(
      type: .application, bomRef: appRef, name: app.name ?? app.bundleID ?? "unknown",
      version: app.version, properties: props)

    var refs = Set([appRef])
    let items: [CycloneDXKit.Component] = components.map { c in
      var ref = "component:\(c.path)"
      while !refs.insert(ref).inserted { ref += "#dup" }
      var p: [Property] = []
      if let v = c.bundleIdentifier {
        p.append(Property(name: "ipa-scanner:bundle_identifier", value: v))
      }
      p.append(
        Property(name: "ipa-scanner:version_confidence", value: c.versionConfidence.rawValue))
      p.append(Property(name: "ipa-scanner:path", value: c.path))
      if let v = c.teamIdentifier {
        p.append(Property(name: "ipa-scanner:team_identifier", value: v))
      }

      let confidence: Double = ["high": 0.9, "medium": 0.6, "low": 0.3][
        c.versionConfidence.rawValue]!
      var methods: [CycloneDXKit.Method] = []
      if c.version != nil {
        methods.append(
          CycloneDXKit.Method(
            technique: .manifestAnalysis, confidence: confidence, value: "Info.plist"))
      }
      if let h = c.executableSHA256 {
        methods.append(
          CycloneDXKit.Method(technique: .hashComparison, confidence: confidence, value: h))
      }
      let version = c.version.flatMap { $0.isEmpty ? nil : $0 }
      return CycloneDXKit.Component(
        type: c.path.hasSuffix(".framework") ? .framework : .library, bomRef: ref, name: c.name,
        version: version, purl: c.purl,
        hashes: c.executableSHA256.map { [Hash(alg: .sha256, content: $0)] },
        properties: p,
        evidence: Evidence(identity: [
          Identity(
            field: c.purl != nil ? .purl : .name, confidence: confidence,
            methods: methods.isEmpty ? nil : methods)
        ]))
    }

    return BOM(
      metadata: Metadata(
        timestamp: generatedAt,
        tools: Tools(components: [
          CycloneDXKit.Component(type: .application, name: tool.name, version: tool.version)
        ]),
        component: appComponent),
      components: items,
      dependencies: [Dependency(ref: appRef, dependsOn: items.compactMap(\.bomRef))])
  }
}
