import Foundation

#if canImport(FoundationNetworking)
  import FoundationNetworking
#endif

public struct OSVVuln: Sendable, Codable, Hashable {
  public var id: String
  public var summary: String?
  public var aliases: [String]
  /// Upper-case label from `database_specific.severity` (GHSA); nil if the record has none.
  public var severityLabel: String?

  public init(
    id: String, summary: String? = nil, aliases: [String] = [], severityLabel: String? = nil
  ) {
    self.id = id
    self.summary = summary
    self.aliases = aliases
    self.severityLabel = severityLabel
  }

  /// CVSS vectors are not scored here, so records without a label map to medium.
  public var severity: Severity {
    switch severityLabel?.uppercased() {
    case "CRITICAL": .critical
    case "HIGH": .high
    case "LOW": .low
    default: .medium
    }
  }
}

public enum OSVError: Error, CustomStringConvertible {
  case http(Int)
  case timeout
  case malformed(String)

  public var description: String {
    switch self {
    case .http(let c): "OSV returned HTTP \(c)"
    case .timeout: "OSV request timed out"
    case .malformed(let m): "OSV response malformed: \(m)"
    }
  }
}

/// Queries api.osv.dev. Network access happens only through `transport`, which tests replace.
public struct OSVClient: Sendable {
  public typealias Transport = @Sendable (URLRequest) throws -> Data

  public var baseURL: URL
  public var transport: Transport
  /// Upper bound on detail lookups per scan.
  public var maxDetailLookups = 100

  public init(
    baseURL: URL = URL(string: "https://api.osv.dev")!, timeout: TimeInterval = 30,
    transport: Transport? = nil
  ) {
    self.baseURL = baseURL
    self.transport = transport ?? Self.urlSessionTransport(timeout: timeout)
  }

  /// Returns the OSV records per purl. An empty list means OSV knows none, which is not proof of safety.
  public func query(purls: [String]) throws -> [String: [OSVVuln]] {
    var result: [String: [OSVVuln]] = [:]
    var details: [String: OSVVuln] = [:]
    let unique = Array(Set(purls)).sorted()
    for chunk in stride(from: 0, to: unique.count, by: 500).map({
      Array(unique[$0..<min($0 + 500, unique.count)])
    }) {
      var req = URLRequest(url: baseURL.appendingPathComponent("v1/querybatch"))
      req.httpMethod = "POST"
      req.setValue("application/json", forHTTPHeaderField: "Content-Type")
      req.httpBody = try JSONSerialization.data(withJSONObject: [
        "queries": chunk.map { ["package": ["purl": $0]] }
      ])
      let data = try transport(req)
      guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
        let results = root["results"] as? [[String: Any]], results.count == chunk.count
      else { throw OSVError.malformed("results missing or not aligned with queries") }
      for (purl, entry) in zip(chunk, results) {
        let vulns = (entry["vulns"] as? [[String: Any]]) ?? []
        result[purl] = try vulns.compactMap { v -> OSVVuln? in
          guard let id = v["id"] as? String else { return nil }
          if details[id] == nil {
            details[id] = details.count < maxDetailLookups ? try detail(id) : OSVVuln(id: id)
          }
          return details[id]
        }
      }
    }
    return result
  }

  private func detail(_ id: String) throws -> OSVVuln {
    var req = URLRequest(url: baseURL.appendingPathComponent("v1/vulns/\(id)"))
    req.httpMethod = "GET"
    let data = try transport(req)
    guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      throw OSVError.malformed("vulnerability \(id)")
    }
    let db = obj["database_specific"] as? [String: Any]
    return OSVVuln(
      id: id, summary: obj["summary"] as? String,
      aliases: (obj["aliases"] as? [String]) ?? [], severityLabel: db?["severity"] as? String)
  }

  /// Blocking URLSession call with a hard timeout.
  public static func urlSessionTransport(timeout: TimeInterval) -> Transport {
    { request in
      var req = request
      req.timeoutInterval = timeout
      let box = ResultBox()
      let sem = DispatchSemaphore(value: 0)
      let task = URLSession.shared.dataTask(with: req) { data, response, error in
        if let error {
          box.set(.failure(error))
        } else if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
          box.set(.failure(OSVError.http(http.statusCode)))
        } else {
          box.set(.success(data ?? Data()))
        }
        sem.signal()
      }
      task.resume()
      if sem.wait(timeout: .now() + timeout) == .timedOut {
        task.cancel()
        throw OSVError.timeout
      }
      return try box.get()
    }
  }

  private final class ResultBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Result<Data, Error> = .failure(OSVError.timeout)
    func set(_ r: Result<Data, Error>) {
      lock.lock()
      value = r
      lock.unlock()
    }
    func get() throws -> Data {
      lock.lock()
      defer { lock.unlock() }
      return try value.get()
    }
  }
}
