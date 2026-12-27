import Testing
import W3C_WebAuthn

@Suite
struct `W3C.WebAuthn.Assertion Tests` {
    @Test
    func `an assertion updates the counter and the flags of the credential`() throws {
        let authenticator = try Authenticator()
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
        let authenticator = try Authenticator()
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
        let authenticator = try Authenticator()
        let credential = try authenticator.register()
        let data = authenticator.data()
        let member = #","topOrigin":"https://example.com""#
        #expect(throws: W3C.WebAuthn.Error.crossOrigin) { try authenticator.assert(data, credential: credential, members: member) }
        #expect(throws: Never.self) {
            try authenticator.assert(data, credential: credential, members: #","crossOrigin":null,"topOrigin":null"#)
        }
    }
}
