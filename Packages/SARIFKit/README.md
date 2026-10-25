# SARIFKit

Codable models for [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/), enough for GitHub Code Scanning. No dependencies; macOS 13+ and Linux.

```swift
import SARIFKit

let rule = ReportingDescriptor(id: "IPA001", shortDescription: Message(text: "ATS disabled"))
let result = Result(ruleId: "IPA001", ruleIndex: 0, level: .warning, message: Message(text: "..."),
                    partialFingerprints: ["primaryLocationLineHash": "..."])
let log = SARIFLog(runs: [Run(tool: Tool(driver: ToolComponent(name: "my-tool", rules: [rule])), results: [result])])
precondition(log.validate().isEmpty)
let json = try log.jsonData()  // sorted keys, nil optionals omitted
```

`PropertyBag` (`[String: SARIFValue]`) holds arbitrary JSON. `validate()` reports structural problems only (version, rule ids and indexes, empty messages, malformed URIs); it is not a JSON-schema validator.

## License

MIT
