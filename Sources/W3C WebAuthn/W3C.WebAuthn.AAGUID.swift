public import W3C

extension W3C.WebAuthn {

    @frozen public struct AAGUID: Sendable, Hashable {

        public let bytes: [UInt8]

        public init?(bytes: [UInt8]) {
            guard bytes.count == 16 else { return nil }
            self.bytes = bytes
        }

        public init?(hex text: String) {
            guard text.utf8.count(where: { $0 != UInt8(ascii: "-") }) == 32 else { return nil }
            var bytes: [UInt8] = []
            bytes.reserveCapacity(16)
            var high: UInt8?
            for digit in text.utf8 where digit != UInt8(ascii: "-") {
                guard let value = Self.value(digit) else { return nil }
                if let first = high {
                    bytes.append(first << 4 | value)
                    high = nil
                } else {
                    high = value
                }
            }
            self.bytes = bytes
        }

        init(uncheckedBytes bytes: [UInt8]) {
            self.bytes = bytes
        }
    }
}

extension W3C.WebAuthn.AAGUID {

    public static let zero = Self(uncheckedBytes: [UInt8](repeating: 0, count: 16))

    public var isZero: Bool { bytes.allSatisfy { $0 == 0 } }

    public var hex: String {
        String(unsafeUninitializedCapacity: bytes.count * 2) { buffer in
            for (index, byte) in bytes.enumerated() {
                unsafe buffer[2 * index] = Self.digit(byte >> 4)
                unsafe buffer[2 * index + 1] = Self.digit(byte & 0x0f)
            }
            return bytes.count * 2
        }
    }

    static func digit(_ value: UInt8) -> UInt8 {
        value < 10 ? UInt8(ascii: "0") + value : UInt8(ascii: "a") + value - 10
    }

    static func value(_ digit: UInt8) -> UInt8? {
        switch digit {
        case UInt8(ascii: "0")...UInt8(ascii: "9"): digit - UInt8(ascii: "0")
        case UInt8(ascii: "a")...UInt8(ascii: "f"): digit - UInt8(ascii: "a") + 10
        case UInt8(ascii: "A")...UInt8(ascii: "F"): digit - UInt8(ascii: "A") + 10
        default: nil
        }
    }
}
