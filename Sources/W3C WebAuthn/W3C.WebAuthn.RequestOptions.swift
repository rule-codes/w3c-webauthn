public import Byte
internal import IETF_RFC_8259
public import W3C

extension W3C.WebAuthn {

    @frozen public struct RequestOptions: Hashable {

        public let relyingParty: RelyingParty

        public let challenge: [Byte]

        public let timeout: UInt32

        public let allowCredentials: [CredentialDescriptor]

        public init(
            relyingParty: RelyingParty,
            challenge: [Byte],
            timeout: Duration = .seconds(300),
            allowCredentials: [CredentialDescriptor] = []
        ) throws(Error) {
            guard challenge.count >= 16 else { throw .challenge }
            guard let timeout = W3C.WebAuthn.milliseconds(timeout) else { throw .timeout }
            self.relyingParty = relyingParty
            self.challenge = challenge
            self.timeout = timeout
            self.allowCredentials = allowCredentials
        }
    }
}

extension W3C.WebAuthn.RequestOptions {

    public var json: [UInt8] {
        let options: [(key: String, value: IETF.RFC.`8259`.Value)] = [
            ("challenge", .string(W3C.WebAuthn.Base64URL.encode(challenge))),
            ("timeout", .number(IETF.RFC.`8259`.Number(Int64(timeout)))),
            ("rpId", .string(relyingParty.id)),
            ("allowCredentials", .array(IETF.RFC.`8259`.Array(allowCredentials.map { $0.json }))),
            ("userVerification", .string(relyingParty.userVerification.rawValue)),
        ]
        return IETF.RFC.`8259`.Encode.encode(.object(IETF.RFC.`8259`.Object(options)))
    }
}
