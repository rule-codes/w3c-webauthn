internal import Byte
internal import IETF_RFC_8259
public import W3C

extension W3C.WebAuthn {

    @frozen public struct ClientData: Sendable, Hashable {

        public let json: [UInt8]

        public let type: String

        public let challenge: [UInt8]

        public let origin: String

        public let crossOrigin: Bool

        public let topOrigin: String?

        public init(json: [UInt8]) throws(W3C.WebAuthn.Error) {
            let value: IETF.RFC.`8259`.Value
            do {
                value = try IETF.RFC.`8259`.Decode.parse(json.map(Byte.init(_:)))
            } catch {
                throw .clientData
            }
            guard let type = value["type"]?.string,
                let encodedChallenge = value["challenge"]?.string,
                let challenge = W3C.WebAuthn.Base64URL.decode(encodedChallenge),
                let origin = value["origin"]?.string
            else { throw .clientData }
            let crossOrigin: Bool
            switch value["crossOrigin"] {
            case nil, .null?: crossOrigin = false
            case .bool(let flag)?: crossOrigin = flag
            default: throw .clientData
            }
            let topOrigin: String?
            switch value["topOrigin"] {
            case nil, .null?: topOrigin = nil
            case .string(let top)?: topOrigin = top
            default: throw .clientData
            }
            self.json = json
            self.type = type
            self.challenge = challenge
            self.origin = origin
            self.crossOrigin = crossOrigin
            self.topOrigin = topOrigin
        }
    }
}

extension W3C.WebAuthn.ClientData {

    public var hash: [UInt8] { W3C.WebAuthn.sha256(json.span.bytes) }
}

extension W3C.WebAuthn.ClientData {

    func verify(
        type expectedType: String,
        challenge expectedChallenge: [UInt8],
        relyingParty: W3C.WebAuthn.RelyingParty
    ) throws(W3C.WebAuthn.Error) {
        guard type == expectedType else { throw .type(type) }
        guard W3C.WebAuthn.constantTimeEqual(challenge, expectedChallenge) else { throw .challenge }
        guard relyingParty.origins.contains(origin) else { throw .origin(origin) }
        if crossOrigin || topOrigin != nil {
            guard relyingParty.allowsCrossOrigin else { throw .crossOrigin }
            if let topOrigin {
                guard relyingParty.topOrigins.contains(topOrigin) else { throw .crossOrigin }
            }
        }
    }
}

extension W3C.WebAuthn {

    static func constantTimeEqual(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        guard a.count == b.count else { return false }
        var difference: UInt8 = 0
        for index in a.indices {
            difference |= a[index] ^ b[index]
        }
        return difference == 0
    }
}
