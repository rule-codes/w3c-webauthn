public import W3C

extension W3C.WebAuthn.RelyingParty {

    @frozen public enum UserVerification: String, Hashable {
        case required
        case preferred
        case discouraged
    }
}
