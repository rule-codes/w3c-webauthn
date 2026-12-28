public import Byte
public import W3C

extension W3C.WebAuthn {

    public enum Assertion {}
}

extension W3C.WebAuthn.Assertion {

    public static func verify(
        clientDataJSON: [UInt8],
        authenticatorData: [UInt8],
        signature: [Byte],
        challenge: [Byte],
        relyingParty: W3C.WebAuthn.RelyingParty,
        credential: W3C.WebAuthn.Credential
    ) throws(W3C.WebAuthn.Error) -> W3C.WebAuthn.Credential {
        let clientData = try W3C.WebAuthn.ClientData(json: clientDataJSON)
        try clientData.verify(type: "webauthn.get", challenge: challenge, relyingParty: relyingParty)

        let data = try W3C.WebAuthn.AuthenticatorData(authenticatorData)
        try data.verify(relyingParty: relyingParty)
        guard data.flags.contains(.backupEligible) == credential.backupEligible else { throw .backupState }

        let publicKey = try W3C.WebAuthn.PublicKey(cose: credential.publicKey, algorithms: relyingParty.algorithms)
        guard publicKey.isValidSignature(signature, for: [Byte](bitPatterns: authenticatorData) + clientData.hash) else {
            throw .signature
        }

        if data.signCount != 0 || credential.signCount != 0 {
            guard data.signCount > credential.signCount else {
                throw .counter(stored: credential.signCount, received: data.signCount)
            }
        }

        var updated = credential
        updated.signCount = data.signCount
        updated.backedUp = data.flags.contains(.backedUp)
        updated.userVerified = data.flags.contains(.userVerified)
        return updated
    }
}
