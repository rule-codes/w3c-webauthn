internal import IETF_RFC_8259
public import W3C

extension W3C.WebAuthn {

    @frozen public struct RequestOptions: Sendable, Hashable {

        public let relyingParty: RelyingParty

        public let challenge: [UInt8]

        public let timeout: Int

        public let allowCredentials: [CredentialDescriptor]

        public init(
            relyingParty: RelyingParty,
            challenge: [UInt8],
            timeout: Duration = .seconds(300),
            allowCredentials: [CredentialDescriptor] = []
        ) {
            precondition(challenge.count >= 16, "a challenge is at least 16 bytes")
            self.relyingParty = relyingParty
            self.challenge = challenge
            self.timeout = W3C.WebAuthn.milliseconds(timeout)
            self.allowCredentials = allowCredentials
        }
    }
}

extension W3C.WebAuthn.RequestOptions {

    public var json: [UInt8] {
        let options: [(key: String, value: IETF.RFC.`8259`.Value)] = [
            ("challenge", .string(W3C.WebAuthn.Base64URL.encode(challenge))),
            ("timeout", .number(IETF.RFC.`8259`.Number(timeout))),
            ("rpId", .string(relyingParty.id)),
            ("allowCredentials", .array(IETF.RFC.`8259`.Array(allowCredentials.map(\.json)))),
            ("userVerification", .string(relyingParty.userVerification.rawValue)),
        ]
        return IETF.RFC.`8259`.Encode.encode(.object(IETF.RFC.`8259`.Object(options)))
    }
}
