import Byte
import Testing
import W3C_WebAuthn

@Suite
struct `W3C.WebAuthn.Registration Tests` {
    @Test
    func `a registration gives the credential its authenticator made`() throws {
        let authenticator = try Authenticator()
        let data = authenticator.data(
            [.userPresent, .userVerified, .backupEligible, .attestedCredentialData],
            count: [1, 2, 3, 4],
            attested: authenticator.publicKey
        )
        let credential = try authenticator.register(data: data)
        #expect(credential.id == [1, 2, 3, 4])
        #expect(credential.publicKey == [Byte](bitPatterns: try IETF.RFC.`8949`.encode(authenticator.publicKey)))
        #expect(credential.signCount == 0x0102_0304)
        #expect(credential.aaguid == W3C.WebAuthn.AAGUID(bytes: [UInt8](repeating: 9, count: 16)))
        #expect(credential.backupEligible)
        #expect(!credential.backedUp)
        #expect(credential.userVerified)
    }

    @Test
    func `a registration without a credential, or with an ID longer than 1023 bytes, is refused`() throws {
        let authenticator = try Authenticator()
        #expect(throws: W3C.WebAuthn.Error.attestedCredentialData) { try authenticator.register(data: authenticator.data()) }
        var long = authenticator
        long.id = [UInt8](repeating: 1, count: 1024)
        #expect(throws: W3C.WebAuthn.Error.credentialID) { try long.register() }
    }

    @Test
    func `an attestation statement must be that of its format`() throws {
        let authenticator = try Authenticator()
        let flags: W3C.WebAuthn.AuthenticatorData.Options = [.userPresent, .attestedCredentialData]
        let signature = try authenticator.signature(
            authenticator.data(flags, attested: authenticator.publicKey),
            authenticator.clientData("webauthn.create")
        )
        let algorithm = IETF.RFC.`8949`.Pair(key: .text("alg"), value: IETF.RFC.`9053`.Algorithm.es256.value)
        let signed = IETF.RFC.`8949`.Pair(key: .text("sig"), value: .bytes([UInt8](bitPatterns: signature)))
        #expect(try authenticator.register(format: "packed", statement: .map([algorithm, signed])).attestationFormat == "packed")

        let other = IETF.RFC.`8949`.Pair(key: .text("alg"), value: IETF.RFC.`9053`.Algorithm.es384.value)
        let extra = IETF.RFC.`8949`.Pair(key: .text("more"), value: .null)
        let wrong = IETF.RFC.`8949`.Pair(key: .text("sig"), value: .bytes([UInt8](bitPatterns: signature.dropLast())))
        let refused: [[IETF.RFC.`8949`.Pair]] = [[], [algorithm], [other, signed], [algorithm, signed, extra], [algorithm, extra], [algorithm, wrong]]
        for statement in refused {
            #expect(throws: W3C.WebAuthn.Error.attestationStatement) {
                try authenticator.register(format: "packed", statement: .map(statement))
            }
        }
        #expect(throws: W3C.WebAuthn.Error.attestationStatement) { try authenticator.register(statement: .map([algorithm])) }

        let chain = IETF.RFC.`8949`.Pair(key: .text("x5c"), value: .array([]))
        #expect(throws: W3C.WebAuthn.Error.attestationFormat("packed")) {
            try authenticator.register(format: "packed", statement: .map([algorithm, signed, chain]))
        }
        #expect(throws: W3C.WebAuthn.Error.attestationFormat("tpm")) { try authenticator.register(format: "tpm") }
    }

    @Test
    func `a challenge of another length is not the one that was sent`() throws {
        let authenticator = try Authenticator()
        for challenge in [Array(Authenticator.challenge.dropLast()), Authenticator.challenge + [Byte](bitPatterns: [0])] {
            #expect(throws: W3C.WebAuthn.Error.challenge) {
                try W3C.WebAuthn.Registration.verify(
                    clientDataJSON: authenticator.clientData("webauthn.create"),
                    attestationObject: [],
                    challenge: challenge,
                    relyingParty: Authenticator.party
                )
            }
        }
    }
}
