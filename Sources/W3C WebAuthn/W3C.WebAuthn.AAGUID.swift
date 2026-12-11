public import W3C

extension W3C.WebAuthn {

    @frozen public struct AAGUID: Sendable, Hashable {

        public let bytes: [UInt8]

        public init?(bytes: [UInt8]) {
            guard bytes.count == 16 else { return nil }
            self.bytes = bytes
        }

        public init?(hex text: String) {
            let digits = Array(text.utf8.filter { $0 != UInt8(ascii: "-") })
            guard digits.count == 32 else { return nil }
            var bytes: [UInt8] = []
            bytes.reserveCapacity(16)
            var index = 0
            while index < 32 {
                guard let high = Self.value(digits[index]), let low = Self.value(digits[index + 1]) else { return nil }
                bytes.append(high << 4 | low)
                index += 2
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
        let digits = Array("0123456789abcdef".utf8)
        var text: [UInt8] = []
        text.reserveCapacity(32)
        for byte in bytes {
            text.append(digits[Int(byte >> 4)])
            text.append(digits[Int(byte & 0x0f)])
        }
        return String(decoding: text, as: UTF8.self)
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
