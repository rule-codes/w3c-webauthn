public import Byte
import Product_Macro
public import W3C

extension W3C.WebAuthn {

    @Memberwise
    @frozen public struct Credential: Hashable {

        public let id: [UInt8]

        public let publicKey: [Byte]

        public var signCount: UInt32

        public let aaguid: AAGUID

        public let backupEligible: Bool

        public var backedUp: Bool

        public var userVerified: Bool

        public let attestationFormat: String
    }
}
