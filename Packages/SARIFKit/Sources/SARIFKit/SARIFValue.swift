import Foundation

/// An arbitrary JSON value, used for SARIF property bags (§3.8).
///
/// Precision limit: integers outside the `Int` range (e.g. `9223372036854775809`) cannot be held
/// exactly and fall back to `.double`, which rounds them; decode-then-encode is therefore not
/// byte-exact for such numbers.
public enum SARIFValue: Codable, Sendable, Hashable {
  /// A JSON string.
  case string(String)
  /// A JSON integer.
  case int(Int)
  /// A JSON non-integer number.
  case double(Double)
  /// A JSON boolean.
  case bool(Bool)
  /// A JSON array.
  case array([SARIFValue])
  /// A JSON object.
  case object([String: SARIFValue])
  /// JSON `null`.
  case null

  /// Decodes any JSON value; integers are preferred over doubles.
  public init(from decoder: any Decoder) throws {
    let c = try decoder.singleValueContainer()
    if c.decodeNil() {
      self = .null
    } else if let v = try? c.decode(Bool.self) {
      self = .bool(v)
    } else if let v = try? c.decode(Int.self) {
      self = .int(v)
    } else if let v = try? c.decode(Double.self) {
      self = .double(v)
    } else if let v = try? c.decode(String.self) {
      self = .string(v)
    } else if let v = try? c.decode([SARIFValue].self) {
      self = .array(v)
    } else {
      self = .object(try c.decode([String: SARIFValue].self))
    }
  }

  /// Encodes the value as plain JSON (no type tags).
  public func encode(to encoder: any Encoder) throws {
    var c = encoder.singleValueContainer()
    switch self {
    case .string(let v): try c.encode(v)
    case .int(let v): try c.encode(v)
    case .double(let v): try c.encode(v)
    case .bool(let v): try c.encode(v)
    case .array(let v): try c.encode(v)
    case .object(let v): try c.encode(v)
    case .null: try c.encodeNil()
    }
  }
}

extension SARIFValue: ExpressibleByStringLiteral, ExpressibleByIntegerLiteral,
  ExpressibleByBooleanLiteral,
  ExpressibleByFloatLiteral, ExpressibleByArrayLiteral, ExpressibleByDictionaryLiteral,
  ExpressibleByNilLiteral
{
  /// Literal support so property bags can be written inline.
  public init(stringLiteral value: String) { self = .string(value) }
  /// Literal support so property bags can be written inline.
  public init(integerLiteral value: Int) { self = .int(value) }
  /// Literal support so property bags can be written inline.
  public init(booleanLiteral value: Bool) { self = .bool(value) }
  /// Literal support so property bags can be written inline.
  public init(floatLiteral value: Double) { self = .double(value) }
  /// Literal support so property bags can be written inline.
  public init(arrayLiteral elements: SARIFValue...) { self = .array(elements) }
  /// Literal support so property bags can be written inline.
  public init(dictionaryLiteral elements: (String, SARIFValue)...) {
    self = .object(Dictionary(elements, uniquingKeysWith: { $1 }))
  }
  /// Literal support so property bags can be written inline.
  public init(nilLiteral: ()) { self = .null }
}

/// A SARIF property bag: a free-form JSON object attached to many SARIF types.
public typealias PropertyBag = [String: SARIFValue]
