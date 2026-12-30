internal import Byte
internal import IETF_RFC_8259
public import W3C

extension W3C.WebAuthn {

    @frozen public struct CredentialDescriptor: Hashable {

        public let id: [UInt8]

        public let transports: [Transport]

        public init(id: [UInt8], transports: [Transport] = []) {
            self.id = id
            self.transports = transports
        }
    }
}

extension W3C.WebAuthn.CredentialDescriptor {

    var json: IETF.RFC.`8259`.Value {
        var members: [(key: String, value: IETF.RFC.`8259`.Value)] = [
            ("type", .string("public-key")),
            ("id", .string(W3C.WebAuthn.Base64URL.encode([Byte](bitPatterns: id)))),
        ]
        if !transports.isEmpty {
            members.append(("transports", .array(IETF.RFC.`8259`.Array(transports.map { $0.json }))))
        }
        return .object(IETF.RFC.`8259`.Object(members))
    }
}
