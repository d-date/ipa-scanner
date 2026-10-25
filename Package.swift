// swift-tools-version: 6.0
import PackageDescription

let package = Package(
  name: "ipa-scanner",
  platforms: [.macOS(.v13)],
  products: [
    .executable(name: "ipa-scanner", targets: ["ipa-scanner"])
  ],
  dependencies: [
    .package(path: "Packages/MachOInspector"),
    .package(path: "Packages/SafeUnzip"),
    .package(path: "Packages/SARIFKit"),
    .package(path: "Packages/CycloneDXKit"),
    .package(url: "https://github.com/apple/swift-argument-parser.git", from: "1.5.0"),
    .package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0"),
  ],
  targets: [
    .target(
      name: "IPAScannerCore",
      dependencies: [
        "MachOInspector",
        "SafeUnzip",
        "SARIFKit",
        "CycloneDXKit",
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
        .product(name: "ZipFixtures", package: "SafeUnzip"),
        .product(name: "MachOFixtures", package: "MachOInspector"),
      ]
    ),
  ]
)
