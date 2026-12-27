internal import ASCII
internal import Byte
public import W3C

extension W3C.WebAuthn {

    @frozen public struct AAGUID: Hashable {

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
                let code: ASCII.Code
                do { code = try ASCII.Code(Byte(digit)) } catch { return nil }
                guard let value = ASCII.Hexadecimal.value(code) else { return nil }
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
        var text = ""
        text.reserveCapacity(32)
        for byte in bytes {
            let codes = ASCII.Hexadecimal.codes(byte, case: .lower)
            text.unicodeScalars.append(Unicode.Scalar(codes.high.underlying))
            text.unicodeScalars.append(Unicode.Scalar(codes.low.underlying))
        }
        return text
    }
}
