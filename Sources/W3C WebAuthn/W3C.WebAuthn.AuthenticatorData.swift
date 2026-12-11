public import W3C

extension W3C.WebAuthn {

    @frozen public struct AuthenticatorData: Sendable, Hashable {

        public let bytes: [UInt8]

        public let relyingPartyIDHash: [UInt8]

        public let flags: Options

        public let signCount: UInt32

        public let attestedCredentialData: AttestedCredentialData?

        public let extensions: IETF.RFC.`8949`.Value?

        public init(_ bytes: [UInt8]) throws(W3C.WebAuthn.Error) {
            guard bytes.count >= 37 else { throw .authenticatorData }
            let flags = Options(rawValue: bytes[32])
            var count: UInt32 = 0
            for byte in bytes[33..<37] {
                count = count << 8 | UInt32(byte)
            }
            var position = 37

            var attested: AttestedCredentialData? = nil
            if flags.contains(.attestedCredentialData) {
                guard bytes.count - position >= 18 else { throw .authenticatorData }
                let aaguid = AAGUID(uncheckedBytes: Array(bytes[position..<(position + 16)]))
                let length = Int(bytes[position + 16]) << 8 | Int(bytes[position + 17])
                position += 18
                guard bytes.count - position >= length else { throw .authenticatorData }
                let credentialID = Array(bytes[position..<(position + length)])
                position += length
                var decoder = IETF.RFC.`8949`.Decoder(bytes, position: Ordinal(UInt(position)))
                let key: IETF.RFC.`9052`.Key
                do {
                    key = try IETF.RFC.`9052`.Key(try decoder.decode())
                } catch {
                    throw .authenticatorData
                }
                attested = AttestedCredentialData(
                    aaguid: aaguid,
                    credentialID: credentialID,
                    publicKey: key,
                    publicKeyBytes: Array(bytes[position..<Int(bitPattern: decoder.position)])
                )
                position = Int(bitPattern: decoder.position)
            }

            var extensions: IETF.RFC.`8949`.Value? = nil
            if flags.contains(.extensionData) {
                var decoder = IETF.RFC.`8949`.Decoder(bytes, position: Ordinal(UInt(position)))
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
            self.relyingPartyIDHash = Array(bytes[0..<32])
            self.flags = flags
            self.signCount = count
            self.attestedCredentialData = attested
            self.extensions = extensions
        }
    }
}

extension W3C.WebAuthn.AuthenticatorData {

    func verify(relyingParty: W3C.WebAuthn.RelyingParty) throws(W3C.WebAuthn.Error) {
        guard W3C.WebAuthn.constantTimeEqual(relyingPartyIDHash, relyingParty.idHash) else { throw .relyingPartyID }
        guard flags.contains(.userPresent) else { throw .userPresence }
        if relyingParty.userVerification == .required {
            guard flags.contains(.userVerified) else { throw .userVerification }
        }
        if flags.contains(.backedUp) {
            guard flags.contains(.backupEligible) else { throw .backupState }
        }
    }
}
