import Byte
import IETF_RFC_8259
import Testing
import W3C_WebAuthn

@Suite
struct `Response Tests` {

    static func base64URL(_ bytes: [UInt8]) -> String {
        let alphabet: [UInt8] = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".utf8)
        var text: [UInt8] = []
        var index = 0
        while index < bytes.count {
            let chunk: [UInt8] = Array(bytes[index..<min(index + 3, bytes.count)])
            var value = 0
            for (offset, byte) in chunk.enumerated() {
                value |= Int(byte) << (16 - 8 * offset)
            }
            for position in (0...chunk.count) {
                text.append(alphabet[(value >> (18 - 6 * position)) & 0x3f])
            }
            index += 3
        }
        return String(decoding: text, as: UTF8.self)
    }

    @Test
    func `a registration in the browser's JSON form is read`() throws {
        let vector = Example.noAttestation
        let id = Self.base64URL(hex(vector.credentialID))
        let response: IETF.RFC.`8259`.Value = [
            "id": .string(id),
            "rawId": .string(id),
            "type": "public-key",
            "response": [
                "clientDataJSON": .string(Self.base64URL(hex(vector.registrationClientDataJSON))),
                "attestationObject": .string(Self.base64URL(hex(vector.attestationObject))),
                "transports": ["internal", "hybrid"],
            ],
            "clientExtensionResults": [:],
        ]
        let read = try W3C.WebAuthn.RegistrationResponse(response)
        #expect(read.id == hex(vector.credentialID))
        #expect(read.attestationObject == hex(vector.attestationObject))
        #expect(read.transports == [.internal, .hybrid])
    }

    @Test
    func `a registration that names no transports has none`() throws {
        let vector = Example.noAttestation
        let response: IETF.RFC.`8259`.Value = [
            "rawId": .string(Self.base64URL(hex(vector.credentialID))),
            "type": "public-key",
            "response": [
                "clientDataJSON": .string(Self.base64URL(hex(vector.registrationClientDataJSON))),
                "attestationObject": .string(Self.base64URL(hex(vector.attestationObject))),
            ],
        ]
        #expect(try W3C.WebAuthn.RegistrationResponse(response).transports == [])
    }

    @Test
    func `an assertion in the browser's JSON form is read, with or without a user handle`() throws {
        let vector = Example.noAttestation
        let id = Self.base64URL(hex(vector.credentialID))
        let body: IETF.RFC.`8259`.Value = [
            "clientDataJSON": .string(Self.base64URL(hex(vector.authenticationClientDataJSON))),
            "authenticatorData": .string(Self.base64URL(hex(vector.authenticatorData))),
            "signature": .string(Self.base64URL(hex(vector.signature))),
            "userHandle": nil,
        ]
        let response: IETF.RFC.`8259`.Value = ["id": .string(id), "rawId": .string(id), "type": "public-key", "response": body]
        let read = try W3C.WebAuthn.AuthenticationResponse(response)
        #expect(read.signature == hex(vector.signature))
        #expect(read.userHandle == nil)
        #expect(throws: W3C.WebAuthn.Error.response) {
            try W3C.WebAuthn.AuthenticationResponse(["id": .string(id), "type": "public-key"])
        }
    }

    @Test
    func `an assertion's user handle is read, and one of another type or encoding is refused`() throws {
        func read(_ handle: IETF.RFC.`8259`.Value) throws(W3C.WebAuthn.Error) -> W3C.WebAuthn.AuthenticationResponse {
            let body: IETF.RFC.`8259`.Value = ["clientDataJSON": "AQ", "authenticatorData": "Ag", "signature": "Aw", "userHandle": handle]
            return try W3C.WebAuthn.AuthenticationResponse(["rawId": "AQID", "type": "public-key", "response": body])
        }
        let response = try read("BAUG")
        #expect(response.id == [1, 2, 3])
        #expect(response.clientDataJSON == [1])
        #expect(response.authenticatorData == [2])
        #expect(response.signature == [Byte](bitPatterns: [3]))
        #expect(response.userHandle == [4, 5, 6])
        for wrong: IETF.RFC.`8259`.Value in ["BAUG=", "%", true] {
            #expect(throws: W3C.WebAuthn.Error.response) { try read(wrong) }
        }
    }

    @Test
    func `a response is that of a public key credential`() throws {
        let assertion: IETF.RFC.`8259`.Value = ["clientDataJSON": "AQ", "authenticatorData": "Ag", "signature": "Aw"]
        #expect(throws: Never.self) { try W3C.WebAuthn.AuthenticationResponse(["rawId": "AQ", "type": "public-key", "response": assertion]) }
        #expect(throws: W3C.WebAuthn.Error.response) {
            try W3C.WebAuthn.AuthenticationResponse(["rawId": "AQ", "type": "password", "response": assertion])
        }
        let attestation: IETF.RFC.`8259`.Value = ["clientDataJSON": "AQ", "attestationObject": "Ag", "transports": ["usb", 1, "nfc"]]
        #expect(throws: W3C.WebAuthn.Error.response) {
            try W3C.WebAuthn.RegistrationResponse(["rawId": "AQ", "type": "password", "response": attestation])
        }
        #expect(throws: W3C.WebAuthn.Error.response) {
            try W3C.WebAuthn.RegistrationResponse(["rawId": "AQ", "type": "public-key", "response": ["clientDataJSON": "AQ"]])
        }
        #expect(try W3C.WebAuthn.RegistrationResponse(["rawId": "AQ", "type": "public-key", "response": attestation]).transports == [.usb, .nfc])
    }
}
