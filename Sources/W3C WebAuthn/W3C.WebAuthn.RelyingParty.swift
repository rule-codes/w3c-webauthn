public import Byte
import Product_Macro
public import W3C

extension W3C.WebAuthn {

    @Memberwise
    @frozen public struct RelyingParty: Hashable {

        public let id: String

        public let name: String

        public let origins: Set<String>

        @Default(UserVerification.required)
        public let userVerification: UserVerification

        @Default([IETF.RFC.`9053`.Algorithm.es256])
        public let algorithms: [IETF.RFC.`9053`.Algorithm]

        @Default(false)
        public let allowsCrossOrigin: Bool

        @Default([])
        public let topOrigins: Set<String>
    }
}

extension W3C.WebAuthn.RelyingParty {

    public var idHash: [Byte] { W3C.WebAuthn.sha256(id.utf8.span.bytes) }
}
