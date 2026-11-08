import Foundation
import Testing

@testable import IPAScannerCore

@Test func processRunnerTimesOutQuickly() throws {
  let start = Date()
  let out = try ProcessRunner.run(URL(fileURLWithPath: "/bin/sleep"), ["5"], timeout: 0.5)
  #expect(out.timedOut)
  #expect(Date().timeIntervalSince(start) < 4)
}

@Test func processRunnerKillsTheWholeProcessGroupOnTimeout() throws {
  // A child that ignores SIGTERM and leaves a grandchild holding stdout open: only killing the
  // process group ends both promptly.
  let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
  let pidFile = dir.appendingPathComponent("grandchild.pid")
  let script = dir.appendingPathComponent("stubborn.sh")
  try """
  #!/bin/sh
  trap '' TERM
  sleep 30 &
  echo $! > "\(pidFile.path)"
  wait
  """.write(to: script, atomically: true, encoding: .utf8)
  try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: script.path)

  let start = Date()
  let out = try ProcessRunner.run(script, [], timeout: 0.5)
  #expect(out.timedOut)
  #expect(Date().timeIntervalSince(start) < 4)
  let pid = try #require(
    Int32(
      String(contentsOf: pidFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)))
  // The grandchild must be gone. In a container PID 1 may never reap orphans, so a zombie
  // (state Z in /proc) counts as dead.
  func isAlive(_ pid: Int32) -> Bool {
    guard kill(pid, 0) == 0 else { return false }
    #if os(Linux)
      if let stat = try? String(contentsOfFile: "/proc/\(pid)/stat", encoding: .utf8),
        let close = stat.lastIndex(of: ")")
      {
        return !stat[stat.index(after: close)...].trimmingCharacters(in: .whitespaces)
          .hasPrefix("Z")
      }
    #endif
    return true
  }
  var alive = true
  for _ in 0..<20 where alive {
    alive = isAlive(pid)
    if alive { usleep(100_000) }
  }
  #expect(!alive)
  if alive { kill(pid, SIGKILL) }
}

@Test func redactorRemovesEmailsAndTokens() {
  let token = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEF"
  let text = Redactor.redact(
    "user a.b@example.com failed, Authorization: Bearer \(token) token=s3cr3t")
  #expect(!text.contains("a.b@example.com"))
  #expect(!text.contains(token))
  #expect(!text.contains("s3cr3t"))
}

/// A shell script standing in for ipatool; behaviour is controlled by marker files in its directory.
private struct FakeIpatool {
  let dir: URL
  var executable: URL { dir.appendingPathComponent("ipatool") }

  init(failures: Int = 0, authenticated: Bool = true, fairplay: Bool = false) throws {
    dir = try Fixtures.tempDirectory()
    let script = """
      #!/bin/bash
      d="$(cd "$(dirname "$0")" && pwd)"
      echo "$@" >> "$d/args.log"
      case " $* " in
        *" --version "*) echo "ipatool 2.9.9"; exit 0;;
        *" auth info "*)
          [ -f "$d/noauth" ] && { echo "not logged in" >&2; exit 1; }
          echo '{"email":"a@b.c"}'; exit 0;;
        *" --help "*) [ -f "$d/fairplay" ] && echo "fairplay-decrypt"; echo usage; exit 0;;
        *" search "*) echo '{"apps":[{"id":123,"bundleID":"com.example.demo","name":"Demo"}]}'; exit 0;;
        *" download "*)
          n=$(cat "$d/count" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "$d/count"
          need=$(cat "$d/failures" 2>/dev/null || echo 0)
          [ "$n" -le "$need" ] && { echo "network error" >&2; exit 1; }
          for a in "$@"; do case "$a" in --output=*) cp "$d/fixture.ipa" "${a#--output=}";; esac; done
          exit 0;;
        *" fairplay-decrypt "*) echo "model rejected" >&2; exit 1;;
      esac
      exit 0
      """
    try script.write(to: executable, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: executable.path)
    try "\(failures)".write(
      to: dir.appendingPathComponent("failures"), atomically: true, encoding: .utf8)
    try IPABuilder().zipData().write(to: dir.appendingPathComponent("fixture.ipa"))
    if !authenticated {
      FileManager.default.createFile(
        atPath: dir.appendingPathComponent("noauth").path, contents: Data())
    }
    if fairplay {
      FileManager.default.createFile(
        atPath: dir.appendingPathComponent("fairplay").path, contents: Data())
    }
  }

  var tool: Ipatool {
    var t = Ipatool(executable: executable)
    t.retryBaseDelay = 0
    return t
  }

  var args: String {
    (try? String(contentsOf: dir.appendingPathComponent("args.log"), encoding: .utf8)) ?? ""
  }
}

@Test func ipatoolVersionIsParsed() throws {
  #expect(try FakeIpatool().tool.version() == "2.9.9")
  #expect(Ipatool.parseVersion("ipatool version 2.7.0\n") == "2.7.0")
}

@Test func ipatoolRetriesThenSucceeds() throws {
  let fake = try FakeIpatool(failures: 2)
  let out = try Fixtures.tempDirectory().appendingPathComponent("a.ipa")
  #expect(try fake.tool.download(.bundleID("com.example.demo"), to: out) == 3)
  #expect(FileManager.default.fileExists(atPath: out.path))
}

@Test func ipatoolGivesUpAfterMaxAttempts() throws {
  let fake = try FakeIpatool(failures: 10)
  let out = try Fixtures.tempDirectory().appendingPathComponent("a.ipa")
  #expect(throws: ScanError.self) { try fake.tool.download(.appID("123"), to: out) }
}

@Test func acquisitionFailsWhenNotAuthenticated() throws {
  let fake = try FakeIpatool(authenticated: false)
  #expect(throws: ScanError.self) {
    try Acquirer(ipatool: fake.tool).acquire(
      .bundleID("com.example.demo"), workDirectory: try Fixtures.tempDirectory(), purchase: false,
      fairplayModel: nil)
  }
  #expect(!fake.args.contains("download"))
}

@Test func optionLikeBundleIDIsRejectedBeforeDownload() throws {
  let fake = try FakeIpatool()
  #expect(throws: ScanError.self) {
    try Acquirer(ipatool: fake.tool).acquire(
      .bundleID("-x"), workDirectory: try Fixtures.tempDirectory(), purchase: false,
      fairplayModel: nil)
  }
  #expect(!fake.args.contains("download"))
}

@Test func fairplayFailureFallsBackToEncryptedIPA() throws {
  let fake = try FakeIpatool(fairplay: true)
  let model = try Fixtures.tempDirectory().appendingPathComponent("model.bin")
  try Data("m".utf8).write(to: model)
  let (url, info) = try Acquirer(ipatool: fake.tool).acquire(
    .bundleID("com.example.demo"), workDirectory: try Fixtures.tempDirectory(), purchase: false,
    fairplayModel: model)
  #expect(info.fairplay == "failed")
  #expect(!url.lastPathComponent.contains("decrypted"))
  #expect(info.encryptedIPASHA256 != nil)
  #expect(info.appID == "123")
}

@Test func ipatoolNeverReceivesAPassword() throws {
  let fake = try FakeIpatool(fairplay: true)
  _ = try? Acquirer(ipatool: fake.tool).acquire(
    .bundleID("com.example.demo"), workDirectory: try Fixtures.tempDirectory(), purchase: true,
    fairplayModel: nil)
  _ = fake.tool.isAuthenticated()
  #expect(!fake.args.isEmpty)
  #expect(!fake.args.lowercased().contains("password"))
  #expect(!fake.args.split(separator: " ").contains("-p"))
}
