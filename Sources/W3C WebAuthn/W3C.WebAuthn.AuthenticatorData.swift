public import W3C

extension W3C.WebAuthn {

    @frozen public struct AuthenticatorData: Hashable {

        public let bytes: [UInt8]

        public let relyingPartyIDHash: [UInt8]

        public let flags: Options

        public let signCount: UInt32

        public let attestedCredentialData: AttestedCredentialData?

        public let extensions: IETF.RFC.`8949`.Value?

        public init(_ bytes: [UInt8]) throws(W3C.WebAuthn.Error) {
            guard bytes.count >= 37 else { throw .authenticatorData }
            let flags = Options(rawValue: bytes[32])
            let relyingPartyIDHash = Array(bytes[0..<32])
            let count = UInt32(bytes[33]) << 24 | UInt32(bytes[34]) << 16 | UInt32(bytes[35]) << 8 | UInt32(bytes[36])
            var position = 37

            var attested: AttestedCredentialData? = nil
            if flags.contains(.attestedCredentialData) {
                guard bytes.count >= 55 else { throw .authenticatorData }
                let aaguid = AAGUID(uncheckedBytes: Array(bytes[37..<53]))
                let start = 55 + (Int(bytes[53]) << 8 | Int(bytes[54]))
                guard bytes.count >= start else { throw .authenticatorData }
                let credentialID = Array(bytes[55..<start])
                var decoder = IETF.RFC.`8949`.Decoder(bytes, position: Ordinal(UInt(bitPattern: start)))
                let key: IETF.RFC.`9052`.Key
                do {
                    key = try IETF.RFC.`9052`.Key(try decoder.decode())
                } catch {
                    throw .authenticatorData
                }
                position = Int(bitPattern: decoder.position)
                attested = AttestedCredentialData(
                    aaguid: aaguid,
                    credentialID: credentialID,
                    publicKey: key,
                    publicKeyBytes: Array(bytes.prefix(position).dropFirst(start))
                )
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
