# CycloneDXKit

Codable models for the [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/) JSON BOM. No dependencies; macOS 13+ and Linux.

```swift
import CycloneDXKit

let lib = Component(type: .library, bomRef: "pkg:swift/Foo@1.0", name: "Foo", version: "1.0",
                    hashes: [Hash(alg: .sha256, content: "...64 hex chars...")],
                    evidence: Evidence(identity: [Identity(field: .purl, confidence: 0.8,
                      methods: [Method(technique: .binaryAnalysis, confidence: 0.8)])]))
let bom = BOM(components: [lib])
precondition(bom.validate().isEmpty)
let json = try bom.jsonData()  // sorted keys, nil optionals omitted
```

`evidence.identity` is an array, as in 1.6. `validate()` reports structural problems only (required fields, unique `bom-ref`, dependency refs, hash length vs. algorithm, confidence in 0...1); it is not a JSON-schema validator. Licenses support `id`/`name` only (no SPDX expressions).

## License

MIT
