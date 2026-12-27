import Testing
import W3C_WebAuthn

@Suite
struct `Options Tests` {
    static let challenge: [UInt8] = Array(0..<16)

    static func creation(
        userID: [UInt8] = [1],
        challenge: [UInt8] = challenge,
        timeout: Duration = .seconds(300)
    ) throws(W3C.WebAuthn.CreationOptions.Error) -> W3C.WebAuthn.CreationOptions {
        try W3C.WebAuthn.CreationOptions(
            relyingParty: Authenticator.party,
            userID: userID,
            userName: "ada",
            userDisplayName: "Ada",
            challenge: challenge,
            timeout: timeout
        )
    }

    @Test
    func `a user handle is 1 to 64 bytes`() {
        #expect(throws: Never.self) { try Self.creation(userID: [UInt8](repeating: 1, count: 64)) }
        for count in [0, 65] {
            #expect(throws: W3C.WebAuthn.CreationOptions.Error.userID) { try Self.creation(userID: [UInt8](repeating: 1, count: count)) }
        }
    }

    @Test
    func `a challenge is at least 16 bytes`() {
        let short = Array(Self.challenge.dropLast())
        #expect(throws: W3C.WebAuthn.CreationOptions.Error.challenge) { try Self.creation(challenge: short) }
        #expect(throws: W3C.WebAuthn.RequestOptions.Error.challenge) {
            try W3C.WebAuthn.RequestOptions(relyingParty: Authenticator.party, challenge: short)
        }
    }

    @Test
    func `a timeout is written in whole milliseconds`() throws {
        let durations: [(Duration, UInt32)] = [
            (.zero, 0), (.microseconds(999), 0), (.milliseconds(300), 300), (.microseconds(1_999_999), 1_999), (.milliseconds(UInt32.max), .max),
        ]
        for (duration, milliseconds) in durations {
            #expect(try Self.creation(timeout: duration).timeout == milliseconds)
            let request = try W3C.WebAuthn.RequestOptions(relyingParty: Authenticator.party, challenge: Self.challenge, timeout: duration)
            #expect(request.timeout == milliseconds)
            #expect(String(decoding: request.json, as: UTF8.self).contains("\"timeout\":\(milliseconds),"))
        }
    }

    @Test
    func `a timeout that is negative, or longer than an unsigned long of milliseconds, is refused`() {
        let durations: [Duration] = [.nanoseconds(-1), .seconds(-1), .milliseconds(UInt32.max) + .nanoseconds(1), .seconds(Int64.max), .seconds(Int64.max) * 2]
        for duration in durations {
            #expect(throws: W3C.WebAuthn.CreationOptions.Error.timeout) { try Self.creation(timeout: duration) }
            #expect(throws: W3C.WebAuthn.RequestOptions.Error.timeout) {
                try W3C.WebAuthn.RequestOptions(relyingParty: Authenticator.party, challenge: Self.challenge, timeout: duration)
            }
        }
    }

    @Test
    func `a credential without known transports is named without them`() throws {
        let options = try W3C.WebAuthn.RequestOptions(relyingParty: Authenticator.party, challenge: Self.challenge, allowCredentials: [.init(id: [1, 2, 3])])
        #expect(String(decoding: options.json, as: UTF8.self).contains(#""allowCredentials":[{"type":"public-key","id":"AQID"}]"#))
    }
}

@Suite
struct `Client Data Tests` {
    static func read(_ members: String) throws(W3C.WebAuthn.Error) -> W3C.WebAuthn.ClientData {
        try W3C.WebAuthn.ClientData(json: Array("{\(members)}".utf8))
    }

    static let required = #""type":"webauthn.get","challenge":"AQID","origin":"https://example.org""#

    @Test
    func `the members of client data are read`() throws {
        let data = try Self.read(Self.required + #","crossOrigin":true,"topOrigin":"https://example.com""#)
        #expect(data.challenge == [1, 2, 3])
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

    @Test
    func `the hash of client data is its SHA-256`() throws {
        let hash = try W3C.WebAuthn.ClientData(json: hex(Example.noAttestation.registrationClientDataJSON)).hash
        #expect(hash.count == 32)
        let party = W3C.WebAuthn.RelyingParty(id: "abc", name: "", origins: [])
        #expect(party.idHash == hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"))
    }
}
