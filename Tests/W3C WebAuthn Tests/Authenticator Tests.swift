import Testing
import W3C_WebAuthn

@Suite
struct `Authenticator Tests` {
    let authenticator: Authenticator

    init() throws {
        self.authenticator = try Authenticator()
    }

    @Test
    func `a registration gives the credential its authenticator made`() throws {
        let data = authenticator.data(
            [.userPresent, .userVerified, .backupEligible, .attestedCredentialData],
            count: [1, 2, 3, 4],
            attested: authenticator.publicKey
        )
        let credential = try authenticator.register(data: data)
        #expect(credential.id == [1, 2, 3, 4])
        #expect(credential.publicKey == IETF.RFC.`8949`.encode(authenticator.publicKey))
        #expect(credential.signCount == 0x0102_0304)
        #expect(credential.aaguid == W3C.WebAuthn.AAGUID(bytes: [UInt8](repeating: 9, count: 16)))
        #expect(credential.backupEligible)
        #expect(!credential.backedUp)
        #expect(credential.userVerified)
    }

    @Test
    func `an assertion updates the counter and the flags of the credential`() throws {
        let created = authenticator.data([.userPresent, .backupEligible, .attestedCredentialData], attested: authenticator.publicKey)
        let credential = try authenticator.register(data: created)
        let data = authenticator.data([.userPresent, .userVerified, .backupEligible, .backedUp], count: [0, 0, 0, 1])
        let updated = try authenticator.assert(data, credential: credential)
        #expect(updated.signCount == 1)
        #expect(updated.backedUp)
        #expect(updated.userVerified)
        #expect(throws: W3C.WebAuthn.Error.counter(stored: 1, received: 1)) { try authenticator.assert(data, credential: updated) }
    }

    @Test
    func `a user must be present, and only an eligible credential is backed up`() throws {
        let credential = try authenticator.register()
        #expect(throws: W3C.WebAuthn.Error.userPresence) {
            try authenticator.assert(authenticator.data([.userVerified]), credential: credential)
        }
        #expect(throws: W3C.WebAuthn.Error.backupState) {
            try authenticator.assert(authenticator.data([.userPresent, .backedUp]), credential: credential)
        }
        #expect(throws: W3C.WebAuthn.Error.backupState) {
            try authenticator.register(
                data: authenticator.data([.userPresent, .backedUp, .attestedCredentialData], attested: authenticator.publicKey)
            )
        }
    }

    @Test
    func `a relying party that expects no embedding refuses a top origin, also without the cross-origin flag`() throws {
        let credential = try authenticator.register()
        let data = authenticator.data()
        let member = #","topOrigin":"https://example.com""#
        #expect(throws: W3C.WebAuthn.Error.crossOrigin) { try authenticator.assert(data, credential: credential, members: member) }
        #expect(throws: Never.self) {
            try authenticator.assert(data, credential: credential, members: #","crossOrigin":null,"topOrigin":null"#)
        }
    }

    @Test
    func `a registration without a credential, or with an ID longer than 1023 bytes, is refused`() throws {
        #expect(throws: W3C.WebAuthn.Error.attestedCredentialData) { try authenticator.register(data: authenticator.data()) }
        var long = authenticator
        long.id = [UInt8](repeating: 1, count: 1024)
        #expect(throws: W3C.WebAuthn.Error.credentialID) { try long.register() }
    }

    @Test
    func `a challenge of another length is not the one that was sent`() throws {
        for challenge in [Array(Authenticator.challenge.dropLast()), Authenticator.challenge + [0]] {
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

    @Test
    func `an attestation statement must be that of its format`() throws {
        let flags: W3C.WebAuthn.AuthenticatorData.Options = [.userPresent, .attestedCredentialData]
        let signature = try authenticator.signature(
            authenticator.data(flags, attested: authenticator.publicKey),
            authenticator.clientData("webauthn.create")
        )
        let algorithm = IETF.RFC.`8949`.Pair(key: .text("alg"), value: IETF.RFC.`9053`.Algorithm.es256.value)
        let signed = IETF.RFC.`8949`.Pair(key: .text("sig"), value: .bytes(signature))
        #expect(try authenticator.register(format: "packed", statement: .map([algorithm, signed])).attestationFormat == "packed")

        let other = IETF.RFC.`8949`.Pair(key: .text("alg"), value: IETF.RFC.`9053`.Algorithm.es384.value)
        let extra = IETF.RFC.`8949`.Pair(key: .text("more"), value: .null)
        let wrong = IETF.RFC.`8949`.Pair(key: .text("sig"), value: .bytes(Array(signature.dropLast())))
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
    func `an attestation object is CBOR with a format, a statement and authenticator data`() {
        let bytes: [[UInt8]] = [
            [],
            [0xff],
            IETF.RFC.`8949`.encode(.map([])),
            IETF.RFC.`8949`.encode(.map([.init(key: .text("fmt"), value: .text("none")), .init(key: .text("attStmt"), value: .map([]))])),
        ]
        for object in bytes {
            #expect(throws: W3C.WebAuthn.Error.attestationObject) { try W3C.WebAuthn.AttestationObject(object) }
        }
    }

    @Test
    func `authenticator data holds the extensions its flag announces`() throws {
        let map = IETF.RFC.`8949`.Value.map([.init(key: .text("credProtect"), value: .unsigned(2))])
        let read = try W3C.WebAuthn.AuthenticatorData(
            authenticator.data(
                [.userPresent, .attestedCredentialData, .extensionData],
                attested: authenticator.publicKey,
                extensions: IETF.RFC.`8949`.encode(map)
            )
        )
        #expect(read.extensions == map)
        #expect(read.attestedCredentialData?.publicKeyBytes == IETF.RFC.`8949`.encode(authenticator.publicKey))
        #expect(read.relyingPartyIDHash == Authenticator.party.idHash)
        let alone = try W3C.WebAuthn.AuthenticatorData(authenticator.data(.extensionData, extensions: [0xa0]))
        #expect(alone.extensions == .map([]))
        #expect(alone.attestedCredentialData == nil)
        for wrong: [UInt8] in [[], [0x80], [0xa1, 0x01], [0xa0, 0x00]] {
            #expect(throws: W3C.WebAuthn.Error.authenticatorData) {
                try W3C.WebAuthn.AuthenticatorData(authenticator.data(.extensionData, extensions: wrong))
            }
        }
    }

    @Test
    func `attested credential data cut short at any byte is refused`() {
        let data = authenticator.data(.attestedCredentialData, attested: authenticator.publicKey)
        #expect(throws: Never.self) { try W3C.WebAuthn.AuthenticatorData(data) }
        for count in 0..<data.count {
            #expect(throws: W3C.WebAuthn.Error.authenticatorData) { try W3C.WebAuthn.AuthenticatorData(Array(data.prefix(count))) }
        }
    }

    @Test
    func `the longest credential ID that its length can state is read`() throws {
        var long = authenticator
        long.id = [UInt8](repeating: 5, count: 0xffff)
        let data = try W3C.WebAuthn.AuthenticatorData(long.data(.attestedCredentialData, attested: long.publicKey))
        #expect(data.attestedCredentialData?.credentialID == long.id)
        #expect(data.attestedCredentialData?.publicKeyBytes == IETF.RFC.`8949`.encode(long.publicKey))
    }

    @Test
    func `the counter is read at its largest value`() throws {
        #expect(try W3C.WebAuthn.AuthenticatorData(authenticator.data(count: [0xff, 0xff, 0xff, 0xff])).signCount == .max)
    }
}

@Suite
struct `Public Key Tests` {
    static func bytes(_ curve: IETF.RFC.`9053`.Curve, x: [UInt8], y: IETF.RFC.`9053`.EC2.PublicKey.Y, algorithm: IETF.RFC.`9053`.Algorithm?) -> [UInt8] {
        IETF.RFC.`8949`.encode(IETF.RFC.`9053`.EC2.PublicKey(curve: curve, x: x, y: y).value(algorithm: algorithm))
    }

    @Test
    func `a key is of an algorithm that the relying party accepts and this package verifies`() throws {
        let key = try Authenticator().key.publicKey
        for algorithm: IETF.RFC.`9053`.Algorithm? in [nil, .es384] {
            #expect(throws: W3C.WebAuthn.Error.algorithm) {
                try W3C.WebAuthn.PublicKey(cose: Self.bytes(.p256, x: key.x, y: .coordinate(key.y), algorithm: algorithm))
            }
        }
        let bytes = Self.bytes(.p256, x: key.x, y: .coordinate(key.y), algorithm: .es256)
        #expect(throws: W3C.WebAuthn.Error.algorithm) { try W3C.WebAuthn.PublicKey(cose: bytes, algorithms: [.es384]) }
        #expect(throws: W3C.WebAuthn.Error.algorithm) {
            try W3C.WebAuthn.PublicKey(cose: Self.bytes(.p256, x: key.x, y: .coordinate(key.y), algorithm: .es384), algorithms: [.es256, .es384])
        }
        #expect(try W3C.WebAuthn.PublicKey(cose: bytes) == .es256(key))
    }

    @Test
    func `a key that is not an uncompressed point of P-256 is refused`() throws {
        let key = try Authenticator().key.publicKey
        let wrong: [[UInt8]] = [
            [],
            Self.bytes(.p256, x: Array(key.x.dropLast()), y: .coordinate(key.y), algorithm: .es256),
            Self.bytes(.p256, x: key.x, y: .sign(true), algorithm: .es256),
            Self.bytes(.p256, x: key.x, y: .coordinate(key.x), algorithm: .es256),
            Self.bytes(.p384, x: key.x + key.x.prefix(16), y: .coordinate(key.y + key.y.prefix(16)), algorithm: .es256),
        ]
        for bytes in wrong {
            #expect(throws: W3C.WebAuthn.Error.publicKey) { try W3C.WebAuthn.PublicKey(cose: bytes) }
        }
    }
}
