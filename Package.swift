// swift-tools-version: 6.0
import PackageDescription

let package = Package(
  name: "ipa-scanner",
  platforms: [.macOS(.v13)],
  products: [
    .executable(name: "ipa-scanner", targets: ["ipa-scanner"])
  ],
  dependencies: [
    .package(url: "https://github.com/d-date/swift-macho-inspector.git", from: "0.1.0"),
    .package(url: "https://github.com/d-date/swift-safe-unzip.git", from: "0.1.0"),
    .package(url: "https://github.com/d-date/swift-sarif.git", from: "0.1.0"),
    .package(url: "https://github.com/d-date/swift-cyclonedx.git", from: "0.1.0"),
    .package(url: "https://github.com/apple/swift-argument-parser.git", from: "1.5.0"),
    .package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0"),
  ],
  targets: [
    .target(
      name: "IPAScannerCore",
      dependencies: [
        .product(name: "MachOInspector", package: "swift-macho-inspector"),
        .product(name: "SafeUnzip", package: "swift-safe-unzip"),
        .product(name: "SARIFKit", package: "swift-sarif"),
        .product(name: "CycloneDXKit", package: "swift-cyclonedx"),
        .product(name: "Crypto", package: "swift-crypto"),
      ]
    ),
    .executableTarget(
      name: "ipa-scanner",
      dependencies: [
        "IPAScannerCore",
        .product(name: "ArgumentParser", package: "swift-argument-parser"),
      ]
    ),
    .testTarget(
      name: "IPAScannerCoreTests",
      dependencies: [
        "IPAScannerCore",
        .product(name: "ZipFixtures", package: "swift-safe-unzip"),
        .product(name: "MachOFixtures", package: "swift-macho-inspector"),
      ]
    ),
  ]
)
