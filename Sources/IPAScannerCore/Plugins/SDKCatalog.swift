import Foundation

/// Bundle identifier -> upstream package. Only identifiers listed here get a purl; anything else is
/// left without one rather than guessed from the framework name.
struct SDKEntry: Sendable {
  var displayName: String
  /// purl without version, e.g. `pkg:swift/github.com/Alamofire/Alamofire`.
  var purlBase: String
  /// Match bundle ids that start with an identifier instead of equal it (Firebase modules).
  var prefix: Bool = false
}

enum SDKCatalog {
  static let entries: [String: SDKEntry] = {
    var t: [String: SDKEntry] = [:]
    func add(_ ids: [String], _ name: String, _ purl: String, prefix: Bool = false) {
      for id in ids { t[id] = SDKEntry(displayName: name, purlBase: purl, prefix: prefix) }
    }
    add(
      ["org.alamofire.Alamofire", "org.cocoapods.Alamofire"], "Alamofire",
      "pkg:swift/github.com/Alamofire/Alamofire")
    add(
      ["io.realm.Realm", "io.realm.RealmSwift", "org.cocoapods.Realm", "org.cocoapods.RealmSwift"],
      "Realm", "pkg:swift/github.com/realm/realm-swift")
    add(
      ["org.cocoapods.SDWebImage", "com.hackemist.SDWebImage"], "SDWebImage",
      "pkg:swift/github.com/SDWebImage/SDWebImage")
    add(
      ["onevcat.Kingfisher", "org.cocoapods.Kingfisher"], "Kingfisher",
      "pkg:swift/github.com/onevcat/Kingfisher")
    add(
      ["com.airbnb.Lottie", "org.cocoapods.lottie-ios"], "Lottie",
      "pkg:swift/github.com/airbnb/lottie-ios")
    add(
      ["org.cocoapods.SnapKit", "SnapKit.SnapKit"], "SnapKit",
      "pkg:swift/github.com/SnapKit/SnapKit")
    add(
      ["org.cocoapods.RxSwift", "RxSwift.RxSwift"], "RxSwift",
      "pkg:swift/github.com/ReactiveX/RxSwift")
    add(
      ["org.cocoapods.Firebase", "com.google.Firebase"], "Firebase",
      "pkg:swift/github.com/firebase/firebase-ios-sdk", prefix: true)
    add(
      ["org.cocoapods.GoogleUtilities", "com.google.GoogleUtilities"], "GoogleUtilities",
      "pkg:swift/github.com/google/GoogleUtilities", prefix: true)
    add(
      ["net.openid.appauth", "org.cocoapods.AppAuth"], "AppAuth",
      "pkg:swift/github.com/openid/AppAuth-iOS")
    add(
      ["org.openssl.OpenSSL", "org.cocoapods.OpenSSL-Universal"], "OpenSSL", "pkg:generic/openssl")
    add(
      ["io.sentry.Sentry", "org.cocoapods.Sentry"], "Sentry",
      "pkg:swift/github.com/getsentry/sentry-cocoa")
    add(
      [
        "com.facebook.sdk.FBSDKCoreKit", "com.facebook.sdk.FBSDKLoginKit",
        "com.facebook.sdk.FBSDKShareKit", "com.facebook.sdk.FBAEMKit", "org.cocoapods.FBSDKCoreKit",
      ],
      "Facebook iOS SDK", "pkg:swift/github.com/facebook/facebook-ios-sdk")
    return t
  }()

  static func lookup(_ bundleID: String) -> SDKEntry? {
    if let e = entries[bundleID] { return e }
    return entries.first { $0.value.prefix && bundleID.hasPrefix($0.key) }?.value
  }
}
