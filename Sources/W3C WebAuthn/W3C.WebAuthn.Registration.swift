public import Byte
public import W3C

extension W3C.WebAuthn {

    public enum Registration {}
}

extension W3C.WebAuthn.Registration {

    public static func verify(
        clientDataJSON: [UInt8],
        attestationObject: [UInt8],
        challenge: [Byte],
        relyingParty: W3C.WebAuthn.RelyingParty
    ) throws(W3C.WebAuthn.Error) -> W3C.WebAuthn.Credential {
        let clientData = try W3C.WebAuthn.ClientData(json: clientDataJSON)
        try clientData.verify(type: "webauthn.create", challenge: challenge, relyingParty: relyingParty)

        let object = try W3C.WebAuthn.AttestationObject(attestationObject)
        let authenticatorData = object.authenticatorData
        try authenticatorData.verify(relyingParty: relyingParty)
        guard let attested = authenticatorData.attestedCredentialData else { throw .attestedCredentialData }

        let publicKey = try W3C.WebAuthn.PublicKey(attested.publicKey, algorithms: relyingParty.algorithms)
        guard attested.credentialID.count <= 1023 else { throw .credentialID }

        try verifyStatement(
            format: object.format,
            statement: IETF.RFC.`8949`.Value.map(object.statement),
            authenticatorData: authenticatorData.bytes,
            clientDataHash: clientData.hash,
            publicKey: publicKey
        )

        return W3C.WebAuthn.Credential(
            id: attested.credentialID,
            publicKey: attested.publicKeyBytes,
            signCount: authenticatorData.signCount,
            aaguid: attested.aaguid,
            backupEligible: authenticatorData.flags.contains(.backupEligible),
            backedUp: authenticatorData.flags.contains(.backedUp),
            userVerified: authenticatorData.flags.contains(.userVerified),
            attestationFormat: object.format
        )
    }

    private static func verifyStatement(
        format: String,
        statement: IETF.RFC.`8949`.Value,
        authenticatorData: [UInt8],
        clientDataHash: [Byte],
        publicKey: W3C.WebAuthn.PublicKey
    ) throws(W3C.WebAuthn.Error) {
        switch format {
        case "none":
            guard statement.map?.isEmpty == true else { throw .attestationStatement }

        case "packed":
            guard statement["x5c"] == nil else { throw .attestationFormat(format) }
            guard let pairs = statement.map, pairs.count == 2,
                let alg = statement["alg"], IETF.RFC.`9053`.Algorithm(alg) == publicKey.algorithm,
                let signature = statement["sig"]?.bytes
            else { throw .attestationStatement }
            guard publicKey.isValidSignature([Byte](bitPatterns: signature), for: [Byte](bitPatterns: authenticatorData) + clientDataHash) else {
                throw .attestationStatement
            }

        default:
            throw .attestationFormat(format)
        }
    }
}
