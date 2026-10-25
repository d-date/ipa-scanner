// swift-tools-version: 6.0
import PackageDescription

let package = Package(
  name: "SARIFKit",
  platforms: [.macOS(.v13)],
  products: [.library(name: "SARIFKit", targets: ["SARIFKit"])],
  targets: [
    .target(name: "SARIFKit"),
    .testTarget(name: "SARIFKitTests", dependencies: ["SARIFKit"]),
  ],
  swiftLanguageModes: [.v6]
)
