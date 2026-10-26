import Foundation
import MachOFixtures
import Testing

@testable import IPAScannerCore

@Suite struct MachOPluginTests {
  private let plugin = MachOPlugin()

  @Test func hardenedUnencryptedBinaryHasNoProtectionFindings() throws {
    let r = try run(plugin, ipa(main: hardenedImage().data()))
    for id in ["IOS-MACHO-001", "IOS-MACHO-002", "IOS-MACHO-003", "IOS-MACHO-004", "IOS-MACHO-008"]
    {
      #expect(r.finding(id) == nil, "unexpected \(id)")
    }
    #expect(r.check("macho-pie")?.outcome == .completed)
    #expect(r.check("macho-stack-canary")?.outcome == .completed)
    #expect(r.check("macho-arc")?.outcome == .completed)
    let summary = try #require(r.finding("IOS-MACHO-100"))
    #expect(summary.evidence["architectures"] == .array(["arm64"]))
    #expect(summary.evidence["encrypted"] == false)
    #expect(r.check("macho-pie")?.mastg == ["MASTG-TEST-0228"])
  }

  @Test func missingPIEIsConfirmed() throws {
    let r = try run(plugin, ipa(main: hardenedImage { $0.flags = 0x85 }.data()))
    let f = try #require(r.finding("IOS-MACHO-001"))
    #expect(f.status == .confirmed && f.severity == .medium && f.mastg == ["MASTG-TEST-0228"])
  }

  @Test func pieNotApplicableToDylibs() throws {
    var fw = hardenedImage {
      $0.fileType = 6
      $0.flags = 0x85
    }
    fw.signature = nil
    let b = ipa(main: hardenedImage().data()) {
      $0.add("Frameworks/Foo.framework/Foo", fw.data())
      $0.add("Frameworks/Foo.framework/Info.plist", utf8(plistXML(["CFBundleExecutable": "Foo"])))
    }
    let r = try run(plugin, b)
    #expect(r.findings("IOS-MACHO-001").isEmpty)
    #expect(r.check("macho-pie")?.outcome == .completed)  // main completed, framework n/a
  }

  @Test func missingCanaryAndARCInObjCBinary() throws {
    let r = try run(
      plugin,
      ipa(main: hardenedImage { $0.symbols = [("_objc_msgSend", 0x01), ("_main", 0x0f)] }.data()))
    let canary = try #require(r.finding("IOS-MACHO-002"))
    #expect(
      canary.status == .potential && canary.confidence == .medium
        && canary.mastg == ["MASTG-TEST-0229"])
    let arc = try #require(r.finding("IOS-MACHO-003"))
    #expect(arc.mastg == ["MASTG-TEST-0230"])
  }

  @Test func swiftBinaryCanaryIsLowConfidenceAndARCSatisfiedBySwiftRelease() throws {
    let syms: [(name: String, type: UInt8)] = [
      ("_swift_release", 0x01), ("_objc_msgSend", 0x01), ("_main", 0x0f),
    ]
    let r = try run(plugin, ipa(main: hardenedImage { $0.symbols = syms }.data()))
    #expect(r.finding("IOS-MACHO-002")?.confidence == .low)
    #expect(r.finding("IOS-MACHO-003") == nil)
  }

  @Test func arcNotApplicableWithoutObjC() throws {
    let r = try run(
      plugin, ipa(main: hardenedImage { $0.symbols = [("_main", 0x0f), ("_puts", 0x01)] }.data()))
    #expect(r.finding("IOS-MACHO-003") == nil)
    #expect(r.check("macho-arc")?.outcome == .notApplicable)
  }

  @Test func executableStackAndWXSegments() throws {
    let img = hardenedImage {
      $0.flags |= 0x2_0000
      $0.extraSegments = [("__WX", 7, 7), ("__MAYBE", 3, 7)]
    }
    let r = try run(plugin, ipa(main: img.data()))
    #expect(r.finding("IOS-MACHO-004")?.status == .confirmed)
    let wx = try #require(r.finding("IOS-MACHO-005"))
    #expect(wx.status == .confirmed && wx.evidence["segment"] == "__WX")
    let maxOnly = try #require(r.finding("IOS-MACHO-006"))
    #expect(maxOnly.status == .potential && maxOnly.evidence["segment"] == "__MAYBE")
  }

  @Test func riskyRPathsOnly() throws {
    let img = hardenedImage {
      $0.rpaths = ["/tmp/evil", "@executable_path/Frameworks", "/usr/lib/swift", "@loader_path/x"]
    }
    let r = try run(plugin, ipa(main: img.data()))
    let f = r.findings("IOS-MACHO-007")
    #expect(f.count == 1)
    #expect(f.first?.evidence["rpath"] == "/tmp/evil" && f.first?.status == .potential)
  }

  @Test func debugSymbols() throws {
    let r = try run(
      plugin, ipa(main: hardenedImage { $0.symbols = TestImage.sampleSymbols }.data()))
    let f = try #require(r.finding("IOS-MACHO-008"))
    #expect(f.mastg == ["MASTG-TEST-0219"] && f.status == .confirmed)
  }

  @Test func dangerousImports() throws {
    let names = [
      "_strcpy", "_rand", "_CC_MD5", "_OBJC_CLASS_$_UIWebView", "_OBJC_CLASS_$_UIPasteboard",
      "_ptrace", "_NSLog", "_OBJC_CLASS_$_LAContext", "_CCCrypt", "_kCCAlgorithmDES",
    ]
    let img = hardenedImage { $0.symbols = TestImage.hardenedSymbols + names.map { ($0, 0x01) } }
    let r = try run(plugin, ipa(main: img.data()))
    #expect(r.finding("IOS-API-001")?.status == .potential)
    #expect(r.finding("IOS-API-002")?.mastg == ["MASTG-TEST-0311"])
    #expect(r.finding("IOS-API-003")?.mastg == ["MASTG-TEST-0211"])
    #expect(r.finding("IOS-API-004")?.mastg == ["MASTG-TEST-0210"])
    #expect(r.finding("IOS-API-005")?.mastg == ["MASTG-TEST-0331"])
    #expect(r.finding("IOS-API-006")?.status == .informational)
    #expect(r.finding("IOS-API-007")?.confidence == .low)
    #expect(r.finding("IOS-API-008")?.mastg == ["MASTG-TEST-0297"])
    #expect(r.finding("IOS-API-009")?.mastg == ["MASTG-TEST-0266", "MASTG-TEST-0268"])
    // CCCrypt arguments cannot be evaluated statically.
    #expect(r.check("macho-dangerous-imports")?.outcome == .partial)
  }

  @Test func importedSymbolsAreNotStringMatched() throws {
    // A defined (not imported) symbol and a data string must not count as an import.
    let img = hardenedImage {
      $0.symbols = TestImage.hardenedSymbols + [("_strcpy", 0x0f)]
      $0.blobs = [(0x1000, utf8("_rand _CC_MD5"))]
    }
    let r = try run(plugin, ipa(main: img.data()))
    #expect(r.finding("IOS-API-001") == nil && r.finding("IOS-API-002") == nil)
  }

  @Test func encryptedBinaryRunsHeaderChecksAndFlagsCodeLevelGap() throws {
    let r = try run(
      plugin,
      ipa(
        main: hardenedImage {
          $0.cryptID = 1
          $0.flags = 0x85
        }.data()))
    #expect(r.finding("IOS-MACHO-009")?.status == .informational)
    #expect(r.finding("IOS-MACHO-001") != nil)  // load commands are outside the crypt range
    #expect(r.check("macho-code-level-analysis")?.outcome == .notTested)
    #expect(r.check("macho-code-level-analysis")?.reason?.contains("decrypt") == true)
  }

  @Test func outOfRangeCryptRecordMakesChecksPartial() throws {
    let r = try run(
      plugin,
      ipa(
        main: hardenedImage {
          $0.cryptID = 1
          $0.cryptOffset = 0x10_0000
          $0.padToCryptRange = false
        }.data()))
    #expect(r.finding("IOS-MACHO-009") != nil)
    let c = try #require(r.check("macho-pie"))
    #expect(c.outcome == .partial && c.reason?.contains("outside the slice") == true)
  }

  @Test func fatBinaryReportsPerArchitecture() throws {
    let arm64 = hardenedImage()
    let armv7 = hardenedImage {
      $0.cpuType = 12
      $0.cpuSubtype = 9
      $0.flags = 0x85
    }
    let data = fat([(0x0100_000c, 0, arm64.data()), (12, 9, armv7.data())])
    let r = try run(plugin, ipa(main: data))
    let summary = try #require(r.finding("IOS-MACHO-100"))
    #expect(summary.evidence["architectures"] == .array(["arm64", "armv7"]))
    #expect(summary.evidence["fat"] == true)
    let pie = try #require(r.finding("IOS-MACHO-001"))
    #expect(pie.evidence["architectures"] == .array(["armv7"]))
  }

  @Test func oldMinimumOSAndOutdatedSignature() throws {
    let img = hardenedImage {
      $0.minOS = 0x0d_0000
      $0.signature = sampleSignature(cdVersion: 0x20100, hashType: 1)
    }
    let r = try run(plugin, ipa(main: img.data()))
    #expect(r.finding("IOS-MACHO-103")?.status == .informational)
    let sig = try #require(r.finding("IOS-MACHO-101"))
    #expect(sig.mastg == ["MASTG-TEST-0220"])
  }

  @Test func networkLibrariesAreInformational() throws {
    let img = hardenedImage {
      $0.extraLibraries = [
        "/System/Library/Frameworks/CFNetwork.framework/CFNetwork",
        "@rpath/OpenSSL.framework/OpenSSL",
      ]
    }
    let f = try #require(try run(plugin, ipa(main: img.data())).finding("IOS-MACHO-102"))
    #expect(f.status == .informational && f.mastg.contains("MASTG-TEST-0345"))
  }

  @Test func notAMachOMainExecutable() throws {
    let r = try run(plugin, ipa(main: utf8("#!/bin/sh\necho hi")))
    #expect(r.finding("IOS-MACHO-000")?.status == .potential)
    #expect(r.check("macho-pie")?.outcome == .notTested)
    #expect(r.findings.allSatisfy { $0.id == "IOS-MACHO-000" })
  }

  @Test func missingMainExecutableIsNotTestedNeverSafe() throws {
    var b = IPABuilder()
    b.add("Other", utf8("x"))
    let r = try run(plugin, b)
    #expect(r.findings.isEmpty)
    #expect(r.check("macho-pie")?.outcome == .notTested)
    #expect(r.check("macho-stack-canary")?.reason?.contains("not found") == true)
  }

  @Test func truncatedMachOIsNotTested() throws {
    let r = try run(plugin, ipa(main: hardenedImage().data().prefix(40)))
    #expect(r.check("macho-pie")?.outcome == .notTested)
    #expect(r.findings.isEmpty)
  }

  @Test func embeddedBinariesGetBaselineChecks() throws {
    let bad = hardenedImage {
      $0.extraSegments = [("__WX", 7, 7)]
      $0.rpaths = ["/opt/lib"]
      $0.cryptID = 1
    }
    let b = ipa(main: hardenedImage().data()) {
      $0.add("Frameworks/libbad.dylib", bad.data())
      $0.add("PlugIns/Share.appex/Share", bad.data())
      $0.add("PlugIns/Share.appex/Info.plist", utf8(plistXML(["CFBundleExecutable": "Share"])))
    }
    let r = try run(plugin, b)
    #expect(
      r.findings("IOS-MACHO-005").compactMap(\.location).sorted() == [
        "Payload/Demo.app/Frameworks/libbad.dylib", "Payload/Demo.app/PlugIns/Share.appex/Share",
      ])
    #expect(r.findings("IOS-MACHO-007").count == 2)
    #expect(r.finding("IOS-MACHO-009")?.evidence["count"] == 2)
  }
}
