// swift-tools-version: 6.0
import PackageDescription

let package = Package(
  name: "MachOInspector",
  platforms: [.macOS(.v13)],
  products: [.library(name: "MachOInspector", targets: ["MachOInspector"])],
  targets: [
    .target(name: "MachOInspector"),
    .testTarget(name: "MachOInspectorTests", dependencies: ["MachOInspector"]),
  ]
)
