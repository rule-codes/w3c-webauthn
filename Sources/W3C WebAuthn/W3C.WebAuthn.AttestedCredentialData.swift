public import Byte
public import W3C

extension W3C.WebAuthn {

    @frozen public struct AttestedCredentialData: Hashable {

        public let aaguid: AAGUID

        public let credentialID: [UInt8]

        public let publicKey: IETF.RFC.`9052`.Key

        public let publicKeyBytes: [Byte]
    }
}
