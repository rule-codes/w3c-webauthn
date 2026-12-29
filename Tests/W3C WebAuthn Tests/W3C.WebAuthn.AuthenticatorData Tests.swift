import Byte
import Testing
import W3C_WebAuthn

@Suite
struct `W3C.WebAuthn.AuthenticatorData Tests` {
    @Test
    func `authenticator data holds the extensions its flag announces`() throws {
        let authenticator = try Authenticator()
        let map = IETF.RFC.`8949`.Value.map([.init(key: .text("credProtect"), value: .unsigned(2))])
        let read = try W3C.WebAuthn.AuthenticatorData(
            authenticator.data(
                [.userPresent, .attestedCredentialData, .extensionData],
                attested: authenticator.publicKey,
                extensions: try IETF.RFC.`8949`.encode(map)
            )
        )
        #expect(read.extensions == map)
        #expect(read.attestedCredentialData?.publicKeyBytes == [Byte](bitPatterns: try IETF.RFC.`8949`.encode(authenticator.publicKey)))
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
    func `attested credential data cut short at any byte is refused`() throws {
        let authenticator = try Authenticator()
        let data = authenticator.data(.attestedCredentialData, attested: authenticator.publicKey)
        #expect(throws: Never.self) { try W3C.WebAuthn.AuthenticatorData(data) }
        for count in 0..<data.count {
            #expect(throws: W3C.WebAuthn.Error.authenticatorData) { try W3C.WebAuthn.AuthenticatorData(Array(data.prefix(count))) }
        }
    }

    @Test
    func `the longest credential ID that its length can state is read`() throws {
        let authenticator = try Authenticator()
        var long = authenticator
        long.id = [UInt8](repeating: 5, count: 0xffff)
        let data = try W3C.WebAuthn.AuthenticatorData(long.data(.attestedCredentialData, attested: long.publicKey))
        #expect(data.attestedCredentialData?.credentialID == long.id)
        #expect(data.attestedCredentialData?.publicKeyBytes == [Byte](bitPatterns: try IETF.RFC.`8949`.encode(long.publicKey)))
    }

    @Test
    func `the counter is read at its largest value`() throws {
        let authenticator = try Authenticator()
        #expect(try W3C.WebAuthn.AuthenticatorData(authenticator.data(count: [0xff, 0xff, 0xff, 0xff])).signCount == .max)
    }
}
