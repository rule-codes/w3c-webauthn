public import Byte
internal import IETF_RFC_8259
public import W3C

extension W3C.WebAuthn {

    @frozen public struct RelatedOrigins: Hashable {

        public let origins: Set<String>

        public init(origins: Set<String>) {
            self.origins = origins
        }
    }
}

extension W3C.WebAuthn.RelatedOrigins {

    public static let path = "/.well-known/webauthn"

    public static let mediaType = "application/json"

    public init(_ relyingParty: W3C.WebAuthn.RelyingParty) {
        self.init(origins: relyingParty.origins)
    }

    public var json: [Byte] {
        let listed = origins.sorted().map { IETF.RFC.`8259`.Value.string($0) }
        return IETF.RFC.`8259`.Encode.encode(.object(IETF.RFC.`8259`.Object([("origins", .array(IETF.RFC.`8259`.Array(listed)))])))
    }
}
