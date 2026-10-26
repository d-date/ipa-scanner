// swift-tools-version: 6.0
import PackageDescription

let package = Package(
  name: "SafeUnzip",
  platforms: [.macOS(.v13)],
  products: [
    .library(name: "SafeUnzip", targets: ["SafeUnzip"]),
    .library(name: "ZipFixtures", targets: ["ZipFixtures"]),
  ],
  targets: [
    .systemLibrary(
      name: "CZlib", path: "Sources/CZlib",
      providers: [.apt(["zlib1g-dev"]), .brew(["zlib"])]),
    .target(name: "SafeUnzip", dependencies: ["CZlib"]),
    .target(name: "ZipFixtures", dependencies: ["CZlib"]),
    .testTarget(name: "SafeUnzipTests", dependencies: ["SafeUnzip", "ZipFixtures"]),
  ],
  swiftLanguageModes: [.v6]
)
