public import Byte
internal import IETF_RFC_8259
public import W3C

extension W3C.WebAuthn {

    @frozen public struct CreationOptions: Hashable {

        public let relyingParty: RelyingParty

        public let userID: [UInt8]

        public let userName: String

        public let userDisplayName: String

        public let challenge: [Byte]

        public let timeout: UInt32

        public let excludeCredentials: [CredentialDescriptor]

        public init(
            relyingParty: RelyingParty,
            userID: [UInt8],
            userName: String,
            userDisplayName: String,
            challenge: [Byte],
            timeout: Duration = .seconds(300),
            excludeCredentials: [CredentialDescriptor] = []
        ) throws(Error) {
            guard (1...64).contains(userID.count) else { throw .userID }
            guard challenge.count >= 16 else { throw .challenge }
            guard let timeout = W3C.WebAuthn.milliseconds(timeout) else { throw .timeout }
            self.relyingParty = relyingParty
            self.userID = userID
            self.userName = userName
            self.userDisplayName = userDisplayName
            self.challenge = challenge
            self.timeout = timeout
            self.excludeCredentials = excludeCredentials
        }
    }
}

extension W3C.WebAuthn.CreationOptions {

    public var json: [UInt8] {
        typealias Members = [(key: String, value: IETF.RFC.`8259`.Value)]
        let parameters: [IETF.RFC.`8259`.Value] = relyingParty.algorithms.map { algorithm in
            let alg = IETF.RFC.`8259`.Value.number(IETF.RFC.`8259`.Number(Int64(algorithm)))
            let members: Members = [("type", .string("public-key")), ("alg", alg)]
            return .object(IETF.RFC.`8259`.Object(members))
        }
        let rp: Members = [("id", .string(relyingParty.id)), ("name", .string(relyingParty.name))]
        let user: Members = [
            ("id", .string(W3C.WebAuthn.Base64URL.encode([Byte](bitPatterns: userID)))),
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
            ("timeout", .number(IETF.RFC.`8259`.Number(Int64(timeout)))),
            ("excludeCredentials", .array(IETF.RFC.`8259`.Array(excludeCredentials.map { $0.json }))),
            ("authenticatorSelection", .object(IETF.RFC.`8259`.Object(selection))),
            ("attestation", .string("none")),
        ]
        return IETF.RFC.`8259`.Encode.encode(.object(IETF.RFC.`8259`.Object(options)))
    }
}
