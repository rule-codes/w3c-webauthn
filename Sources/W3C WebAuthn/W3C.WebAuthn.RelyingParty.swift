public import W3C

extension W3C.WebAuthn {

    @frozen public struct RelyingParty: Sendable, Hashable {

        public let id: String

        public let name: String

        public let origins: Set<String>

        public let userVerification: UserVerification

        public let algorithms: [IETF.RFC.`9053`.Algorithm]

        public let allowsCrossOrigin: Bool

        public let topOrigins: Set<String>

        public init(
            id: String,
            name: String,
            origins: Set<String>,
            userVerification: UserVerification = .required,
            algorithms: [IETF.RFC.`9053`.Algorithm] = [.es256],
            allowsCrossOrigin: Bool = false,
            topOrigins: Set<String> = []
        ) {
            self.id = id
            self.name = name
            self.origins = origins
            self.userVerification = userVerification
            self.algorithms = algorithms
            self.allowsCrossOrigin = allowsCrossOrigin
            self.topOrigins = topOrigins
        }
    }
}

extension W3C.WebAuthn.RelyingParty {

    public var idHash: [UInt8] { W3C.WebAuthn.sha256(id.utf8.span.bytes) }
}
