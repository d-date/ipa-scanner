// swift-tools-version: 6.0
import PackageDescription

let package = Package(
  name: "SafeUnzip",
  platforms: [.macOS(.v13)],
  products: [
    .library(name: "SafeUnzip", targets: ["SafeUnzip"]),
    .library(name: "ZipFixtures", targets: ["ZipFixtures"]),
  ],
  dependencies: [
    .package(url: "https://github.com/weichsel/ZIPFoundation.git", from: "0.9.20")
  ],
  targets: [
    .target(
      name: "SafeUnzip", dependencies: [.product(name: "ZIPFoundation", package: "ZIPFoundation")]),
    .target(
      name: "ZipFixtures", dependencies: [.product(name: "ZIPFoundation", package: "ZIPFoundation")]
    ),
    .testTarget(name: "SafeUnzipTests", dependencies: ["SafeUnzip", "ZipFixtures"]),
  ],
  swiftLanguageModes: [.v6]
)
