# SARIFKit

Codable Swift models for [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html), enough to produce files GitHub Code Scanning accepts. No dependencies; macOS 13+ and Linux; Swift 6.

## Installation

```swift
.package(url: "https://github.com/d-date/swift-sarif.git", from: "0.1.0")
// target dependency:
.product(name: "SARIFKit", package: "swift-sarif")
```

## Usage

```swift
import SARIFKit

let rule = ReportingDescriptor(
  id: "APP001", shortDescription: Message(text: "ATS disabled"),
  defaultConfiguration: ReportingConfiguration(level: .warning))
let result = SARIFResult(
  ruleId: "APP001", ruleIndex: 0, level: .warning,
  message: Message(text: "NSAllowsArbitraryLoads is true"),
  locations: [
    Location(
      physicalLocation: PhysicalLocation(
        artifactLocation: ArtifactLocation(uri: "Payload/App.app/Info.plist"),
        region: Region(startLine: 3)))
  ],
  properties: ["tags": ["security"]])
let log = SARIFLog(runs: [
  Run(tool: Tool(driver: ToolComponent(name: "my-tool", rules: [rule])), results: [result])
])
precondition(log.validate().isEmpty)
let json = try log.jsonData()  // sorted keys, nil optionals omitted
```

## Decoding

Use `SARIFLog.decode(_:maxBytes:allowUnsupportedMembers:)` for untrusted input. It rejects input over `maxBytes` (default 64 MiB, a simple resource budget) with `SARIFDecodingError.inputTooLarge`, and, unless `allowUnsupportedMembers: true`, throws `SARIFDecodingError.unsupportedMember("$.runs[0].results[3].suppressions")` when the document has a member this package does not model (and would therefore drop on re-encoding, which could change how a CI gate reads it). Plain `JSONDecoder().decode(SARIFLog.self, ...)` is a **lossy subset decode** with no such check. `$schema` and omitted `results`/`rules` arrays are accepted on decode.

## Naming

Type names follow the SARIF spec (`Run`, `Tool`, `Location`, `Region`, `Message`, `Invocation`, `Artifact`, `Level`, `Kind`) except where they would collide with the standard library or Foundation:

| SARIF object | Swift type | Why |
| --- | --- | --- |
| `result` | `SARIFResult` | `Result` would shadow `Swift.Result` for every importer |
| `notification` | `SARIFNotification` | `Notification` would shadow `Foundation.Notification` |

JSON keys are unchanged. All model types are `Codable`, `Sendable` and `Hashable` and have public memberwise initializers. `PropertyBag` (`[String: SARIFValue]`) holds arbitrary JSON.

## Supported version and limitations

- SARIF 2.1.0 only. Only a subset of the spec is modelled (runs, tool/rules, results with physical locations, invocations with notifications, artifacts, property bags); code flows, fixes, graphs, taxonomies etc. are not.
- Property-bag integers outside the `Int` range (e.g. `9223372036854775809`) become an inexact `.double`.
- `validate()` is a cheap structural check (version, rule ids and `ruleIndex`, empty messages/descriptions, URI syntax of every URI field incl. malformed `%` escapes, region bounds, `artifact.length >= -1`). It is **not** full JSON-schema validation; validate output against the [official schema](https://json.schemastore.org/sarif-2.1.0.json) if you need that.

## Verifying output against the schema

`SAMPLE_OUT_DIR=/tmp/out swift test` writes `sample.sarif`; then
`uvx check-jsonschema --schemafile https://json.schemastore.org/sarif-2.1.0.json /tmp/out/sample.sarif`.

## License

MIT
