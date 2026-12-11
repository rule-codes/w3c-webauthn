public import W3C

extension W3C.WebAuthn {

    @frozen public struct Credential: Sendable, Hashable {

        public let id: [UInt8]

        public let publicKey: [UInt8]

        public var signCount: UInt32

        public let aaguid: AAGUID

        public let backupEligible: Bool

        public var backedUp: Bool

        public var userVerified: Bool

        public let attestationFormat: String

        public init(
            id: [UInt8],
            publicKey: [UInt8],
            signCount: UInt32,
            aaguid: AAGUID,
            backupEligible: Bool,
            backedUp: Bool,
            userVerified: Bool,
            attestationFormat: String
        ) {
            self.id = id
            self.publicKey = publicKey
            self.signCount = signCount
            self.aaguid = aaguid
            self.backupEligible = backupEligible
            self.backedUp = backedUp
            self.userVerified = userVerified
            self.attestationFormat = attestationFormat
        }
    }
}
