internal import IETF_RFC_8259
public import W3C

extension W3C.WebAuthn {

    @frozen public struct CreationOptions: Sendable, Hashable {

        public let relyingParty: RelyingParty

        public let userID: [UInt8]

        public let userName: String

        public let userDisplayName: String

        public let challenge: [UInt8]

        public let timeout: Int

        public let excludeCredentials: [CredentialDescriptor]

        public init(
            relyingParty: RelyingParty,
            userID: [UInt8],
            userName: String,
            userDisplayName: String,
            challenge: [UInt8],
            timeout: Duration = .seconds(300),
            excludeCredentials: [CredentialDescriptor] = []
        ) {
            precondition((1...64).contains(userID.count), "a user handle is 1 to 64 bytes")
            precondition(challenge.count >= 16, "a challenge is at least 16 bytes")
            self.relyingParty = relyingParty
            self.userID = userID
            self.userName = userName
            self.userDisplayName = userDisplayName
            self.challenge = challenge
            self.timeout = W3C.WebAuthn.milliseconds(timeout)
            self.excludeCredentials = excludeCredentials
        }
    }
}

extension W3C.WebAuthn.CreationOptions {

    public var json: [UInt8] {
        typealias Members = [(key: String, value: IETF.RFC.`8259`.Value)]
        let parameters: [IETF.RFC.`8259`.Value] = relyingParty.algorithms.map { algorithm in
            // swift-linter:disable:next raw value access
            // REASON: a COSE algorithm's `alg` is its registry integer; ietf-rfc-9053 gives the identifier no typed number.
            let alg = IETF.RFC.`8259`.Value.number(IETF.RFC.`8259`.Number(Int(algorithm.rawValue)))
            let members: Members = [("type", .string("public-key")), ("alg", alg)]
            return .object(IETF.RFC.`8259`.Object(members))
        }
        let rp: Members = [("id", .string(relyingParty.id)), ("name", .string(relyingParty.name))]
        let user: Members = [
            ("id", .string(W3C.WebAuthn.Base64URL.encode(userID))),
            ("name", .string(userName)),
            ("displayName", .string(userDisplayName)),
        ]
        let selection: Members = [
            ("residentKey", .string("required")),
            ("requireResidentKey", .bool(true)),
            ("userVerification", .string(relyingParty.userVerification.rawValue)),
        ]
        let options: Members = [
            ("rp", .object(IETF.RFC.`8259`.Object(rp))),
            ("user", .object(IETF.RFC.`8259`.Object(user))),
            ("challenge", .string(W3C.WebAuthn.Base64URL.encode(challenge))),
            ("pubKeyCredParams", .array(IETF.RFC.`8259`.Array(parameters))),
            ("timeout", .number(IETF.RFC.`8259`.Number(timeout))),
            ("excludeCredentials", .array(IETF.RFC.`8259`.Array(excludeCredentials.map(\.json)))),
            ("authenticatorSelection", .object(IETF.RFC.`8259`.Object(selection))),
            ("attestation", .string("none")),
        ]
        return IETF.RFC.`8259`.Encode.encode(.object(IETF.RFC.`8259`.Object(options)))
    }
}
