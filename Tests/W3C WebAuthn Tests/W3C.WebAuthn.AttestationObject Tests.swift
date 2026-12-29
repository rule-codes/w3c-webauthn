import Testing
import W3C_WebAuthn

@Suite
struct `W3C.WebAuthn.AttestationObject Tests` {
    @Test
    func `an attestation object is CBOR with a format, a statement and authenticator data`() throws {
        let bytes: [[UInt8]] = [
            [],
            [0xff],
            try IETF.RFC.`8949`.encode(.map([])),
            try IETF.RFC.`8949`.encode(.map([.init(key: .text("fmt"), value: .text("none")), .init(key: .text("attStmt"), value: .map([]))])),
        ]
        for object in bytes {
            #expect(throws: W3C.WebAuthn.Error.attestationObject) { try W3C.WebAuthn.AttestationObject(object) }
        }
    }
}
