internal import IETF_RFC_8259
public import W3C

extension W3C.WebAuthn {

    @frozen public struct Transport: RawRepresentable, Sendable, Hashable {

        public let rawValue: String

        public init(rawValue: String) {
            self.rawValue = rawValue
        }
    }
}

extension W3C.WebAuthn.Transport {

    public static let usb = Self(rawValue: "usb")
    public static let nfc = Self(rawValue: "nfc")
    public static let ble = Self(rawValue: "ble")
    public static let smartCard = Self(rawValue: "smart-card")
    public static let hybrid = Self(rawValue: "hybrid")
    public static let `internal` = Self(rawValue: "internal")
}

extension W3C.WebAuthn.Transport {

    var json: IETF.RFC.`8259`.Value { .string(rawValue) }
}
