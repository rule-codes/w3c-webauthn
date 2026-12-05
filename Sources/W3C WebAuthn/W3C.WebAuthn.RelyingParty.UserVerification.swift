public import W3C

extension W3C.WebAuthn.RelyingParty {

    /// `UserVerificationRequirement` (section 5.8.6).
    public enum UserVerification: String, Sendable, Hashable {
        case required
        case preferred
        case discouraged
    }
}
