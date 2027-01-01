import Byte
import Testing
import W3C_WebAuthn

extension W3C.WebAuthn.RelatedOrigins {
    @Suite struct Test {
        @Suite struct Unit {}
    }
}

extension W3C.WebAuthn.RelatedOrigins.Test.Unit {

    @Test
    func `the document lists a relying party's origins in order`() {
        let party = W3C.WebAuthn.RelyingParty(id: "example.org", name: "Example", origins: ["https://sign-in.example.org", "https://sign-in.example.net"])
        let document = W3C.WebAuthn.RelatedOrigins(party)
        #expect(String(decoding: document.json, as: UTF8.self) == #"{"origins":["https://sign-in.example.net","https://sign-in.example.org"]}"#)
        #expect(W3C.WebAuthn.RelatedOrigins.path == "/.well-known/webauthn")
    }

    @Test
    func `a credential of the RP ID is accepted from each listed origin and from no other`() throws {
        let both = W3C.WebAuthn.RelyingParty(id: "example.org", name: "Example", origins: ["https://example.org", "https://sign-in.example.net"], userVerification: .preferred)
        let other = W3C.WebAuthn.RelyingParty(id: "example.org", name: "Example", origins: ["https://sign-in.example.net"], userVerification: .preferred)
        let vector = Example.noAttestation
        _ = try W3C.WebAuthn.Test.register(vector, relyingParty: both)
        #expect(throws: W3C.WebAuthn.Error.origin("https://example.org")) {
            _ = try W3C.WebAuthn.Test.register(vector, relyingParty: other)
        }
    }
}
