import Testing
import W3C_WebAuthn

@Suite
struct `W3C.WebAuthn.RelyingParty Tests` {
    @Test
    func `the hash of an RP ID is its SHA-256`() {
        let party = W3C.WebAuthn.RelyingParty(id: "abc", name: "", origins: [])
        #expect(party.idHash == hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"))
    }
}
