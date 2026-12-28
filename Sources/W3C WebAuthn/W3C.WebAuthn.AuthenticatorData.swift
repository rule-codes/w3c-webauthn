public import Byte
public import W3C

extension W3C.WebAuthn {

    @frozen public struct AuthenticatorData: Hashable {

        public let bytes: [UInt8]

        public let relyingPartyIDHash: [Byte]

        public let flags: Options

        public let signCount: UInt32

        public let attestedCredentialData: AttestedCredentialData?

        public let extensions: IETF.RFC.`8949`.Value?

        public init(_ bytes: [UInt8]) throws(W3C.WebAuthn.Error) {
            guard bytes.count >= 37 else { throw .authenticatorData }
            let flags = Options(rawValue: bytes[32])
            let relyingPartyIDHash = [Byte](bitPatterns: bytes.prefix(32))
            let count = UInt32(bytes[33]) << 24 | UInt32(bytes[34]) << 16 | UInt32(bytes[35]) << 8 | UInt32(bytes[36])
            var position = 37

            var attested: AttestedCredentialData? = nil
            if flags.contains(.attestedCredentialData) {
                guard bytes.count >= 55 else { throw .authenticatorData }
                let aaguid = AAGUID(uncheckedBytes: Array(bytes.dropFirst(37).prefix(16)))
                let length = Int(UInt16(bytes[53]) << 8 | UInt16(bytes[54]))
                let credentialID = Array(bytes.dropFirst(55).prefix(length))
                guard credentialID.count == length else { throw .authenticatorData }
                let start = 55 + length
                var decoder = IETF.RFC.`8949`.Decoder(bytes, position: Ordinal(UInt(bitPattern: start)))
                let key: IETF.RFC.`9052`.Key
                do {
                    key = try IETF.RFC.`9052`.Key(try decoder.decode())
                } catch {
                    throw .authenticatorData
                }
                let end = max(0, Int(bitPattern: decoder.position))
                attested = AttestedCredentialData(
                    aaguid: aaguid,
                    credentialID: credentialID,
                    publicKey: key,
                    publicKeyBytes: [Byte](bitPatterns: bytes.prefix(end).dropFirst(start))
                )
                position = end
            }

            var extensions: IETF.RFC.`8949`.Value? = nil
            if flags.contains(.extensionData) {
                var decoder = IETF.RFC.`8949`.Decoder(bytes, position: Ordinal(UInt(bitPattern: position)))
                let value: IETF.RFC.`8949`.Value
                do {
                    value = try decoder.decode()
                } catch {
                    throw .authenticatorData
                }
                guard case .map = value else { throw .authenticatorData }
                extensions = value
                position = Int(bitPattern: decoder.position)
            }

            guard position == bytes.count else { throw .authenticatorData }
            self.bytes = bytes
            self.relyingPartyIDHash = relyingPartyIDHash
            self.flags = flags
            self.signCount = count
            self.attestedCredentialData = attested
            self.extensions = extensions
        }
    }
}

extension W3C.WebAuthn.AuthenticatorData {

    func verify(relyingParty: W3C.WebAuthn.RelyingParty) throws(W3C.WebAuthn.Error) {
        guard relyingPartyIDHash.matches(secret: relyingParty.idHash) else { throw .relyingPartyID }
        guard flags.contains(.userPresent) else { throw .userPresence }
        if relyingParty.userVerification == .required {
            guard flags.contains(.userVerified) else { throw .userVerification }
        }
        if flags.contains(.backedUp) {
            guard flags.contains(.backupEligible) else { throw .backupState }
        }
    }
}
