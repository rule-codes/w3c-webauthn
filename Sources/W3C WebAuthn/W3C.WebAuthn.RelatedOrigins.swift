internal import IETF_RFC_8259
public import W3C

extension W3C.WebAuthn {

    /// The related origins of a relying party (section 5.11): the origins outside its RP ID that may run
    /// ceremonies for it. The relying party serves them as a JSON document at ``path`` under `https://<RP ID>`,
    /// which a browser reads when a page at another origin names the RP ID.
    public struct RelatedOrigins: Sendable, Hashable {

        /// The origins, such as `https://example.net`.
        public let origins: Set<String>

        public init(origins: Set<String>) {
            self.origins = origins
        }
    }
}

extension W3C.WebAuthn.RelatedOrigins {

    /// The well-known path of the document (section 5.11.1).
    public static let path = "/.well-known/webauthn"

    /// The media type the document is served with.
    public static let mediaType = "application/json"

    /// Every origin `relyingParty` accepts ceremonies from.
    public init(_ relyingParty: W3C.WebAuthn.RelyingParty) {
        self.init(origins: relyingParty.origins)
    }

    /// The document: an object whose `origins` lists the origins, in order.
    public var json: [UInt8] {
        let listed = origins.sorted().map { IETF.RFC.`8259`.Value.string($0) }
        return IETF.RFC.`8259`.Encode.encode(.object(IETF.RFC.`8259`.Object([("origins", .array(IETF.RFC.`8259`.Array(listed)))])))
    }
}
