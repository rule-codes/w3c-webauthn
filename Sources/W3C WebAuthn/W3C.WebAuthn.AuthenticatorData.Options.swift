public import W3C

extension W3C.WebAuthn.AuthenticatorData {

    /// The flags byte of authenticator data (section 6.1).
    public struct Options: OptionSet, Sendable, Hashable {

        public let rawValue: UInt8

        public init(rawValue: UInt8) {
            self.rawValue = rawValue
        }
    }
}

extension W3C.WebAuthn.AuthenticatorData.Options {

    /// UP: the user was present.
    public static let userPresent = Self(rawValue: 0x01)

    /// UV: the user was verified, by biometrics or a PIN.
    public static let userVerified = Self(rawValue: 0x04)

    /// BE: the credential may be backed up, synced to other devices.
    public static let backupEligible = Self(rawValue: 0x08)

    /// BS: the credential is backed up now.
    public static let backedUp = Self(rawValue: 0x10)

    /// AT: attested credential data follows.
    public static let attestedCredentialData = Self(rawValue: 0x40)

    /// ED: extension data follows.
    public static let extensionData = Self(rawValue: 0x80)
}

extension W3C.WebAuthn {

    @available(*, deprecated, renamed: "W3C.WebAuthn.AuthenticatorData.Options")
    public typealias Flags = AuthenticatorData.Options
}
