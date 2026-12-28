import Byte
import Testing
import W3C_WebAuthn

@Suite
struct `W3C.WebAuthn.ClientData Tests` {
    static func read(_ members: String) throws(W3C.WebAuthn.Error) -> W3C.WebAuthn.ClientData {
        try W3C.WebAuthn.ClientData(json: Array("{\(members)}".utf8))
    }

    static let required = #""type":"webauthn.get","challenge":"AQID","origin":"https://example.org""#

    @Test
    func `the members of client data are read`() throws {
        let data = try Self.read(Self.required + #","crossOrigin":true,"topOrigin":"https://example.com""#)
        #expect(data.challenge == [Byte](bitPatterns: [1, 2, 3]))
        #expect(data.crossOrigin)
        #expect(data.topOrigin == "https://example.com")
        let bare = try Self.read(Self.required)
        #expect(!bare.crossOrigin)
        #expect(bare.topOrigin == nil)
    }

    @Test(
        arguments: [
            "\"",
            #""challenge":"AQID","origin":"https://example.org""#,
            #""type":"webauthn.get","origin":"https://example.org""#,
            #""type":"webauthn.get","challenge":"AQID""#,
            #""type":"webauthn.get","challenge":"AQI=","origin":"https://example.org""#,
            required + #","crossOrigin":"true""#,
            required + #","topOrigin":1"#,
        ]
    )
    func `client data that lacks a member or has one of another type is refused`(_ members: String) {
        #expect(throws: W3C.WebAuthn.Error.clientData) { try Self.read(members) }
    }
}
