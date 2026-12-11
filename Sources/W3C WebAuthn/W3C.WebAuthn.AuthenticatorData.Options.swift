public import W3C

extension W3C.WebAuthn.AuthenticatorData {

    @frozen public struct Options: OptionSet, Sendable, Hashable {

        public let rawValue: UInt8

        public init(rawValue: UInt8) {
            self.rawValue = rawValue
        }
    }
}

extension W3C.WebAuthn.AuthenticatorData.Options {

    public static let userPresent = Self(rawValue: 0x01)

    public static let userVerified = Self(rawValue: 0x04)

    public static let backupEligible = Self(rawValue: 0x08)

    public static let backedUp = Self(rawValue: 0x10)

    public static let attestedCredentialData = Self(rawValue: 0x40)

    public static let extensionData = Self(rawValue: 0x80)
}
