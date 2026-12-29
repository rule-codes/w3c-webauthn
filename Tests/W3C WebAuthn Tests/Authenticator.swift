import Byte
import IETF_RFC_8259
import W3C_WebAuthn

struct Authenticator {
    static let challenge = [Byte](bitPatterns: 100..<116)

    static let party = W3C.WebAuthn.RelyingParty(
        id: "example.org",
        name: "Example",
        origins: ["https://example.org"],
        userVerification: .preferred
    )

    let key: NIST.FIPS.`186`.ECDSA.P256.PrivateKey

    var id: [UInt8] = [1, 2, 3, 4]

    init() throws {
        self.key = try NIST.FIPS.`186`.ECDSA.P256.PrivateKey(rawRepresentation: [UInt8](repeating: 7, count: 32))
    }
}

extension Authenticator {
    var publicKey: IETF.RFC.`8949`.Value {
        IETF.RFC.`9053`.EC2.PublicKey(curve: .p256, x: key.publicKey.x, y: .coordinate(key.publicKey.y)).value(algorithm: .es256)
    }

    func clientData(_ type: String, _ members: String = "") -> [UInt8] {
        let challenge = `Response Tests`.base64URL([UInt8](bitPatterns: Self.challenge))
        return Array(#"{"type":"\#(type)","challenge":"\#(challenge)","origin":"https://example.org"\#(members)}"#.utf8)
    }

    func data(
        _ flags: W3C.WebAuthn.AuthenticatorData.Options = .userPresent,
        count: [UInt8] = [0, 0, 0, 0],
        attested: IETF.RFC.`8949`.Value? = nil,
        extensions: [UInt8] = []
    ) -> [UInt8] {
        var bytes = [UInt8](bitPatterns: Self.party.idHash) + [flags.rawValue] + count
        if let attested {
            bytes += [UInt8](repeating: 9, count: 16) + [UInt8(id.count >> 8), UInt8(id.count & 0xff)] + id
            bytes += Self.written(attested)
        }
        return bytes + extensions
    }

    func signature(_ data: [UInt8], _ clientData: [UInt8]) throws -> [Byte] {
        let signature = key.signature(for: data + [UInt8](bitPatterns: try W3C.WebAuthn.ClientData(json: clientData).hash))
        let body = Self.integer(signature.r) + Self.integer(signature.s)
        return [Byte](bitPatterns: [0x30, UInt8(body.count)] + body)
    }

    static func integer(_ magnitude: [UInt8]) -> [UInt8] {
        var digits = Array(magnitude.drop { $0 == 0 })
        if digits.first.map({ $0 >= 0x80 }) ?? true { digits.insert(0, at: 0) }
        return [0x02, UInt8(digits.count)] + digits
    }

    static func written(_ value: IETF.RFC.`8949`.Value) -> [UInt8] {
        do throws(IETF.RFC.`8949`.Error) {
            return try IETF.RFC.`8949`.encode(value)
        } catch {
            preconditionFailure("an authenticator writes only what is read back: \(error)")
        }
    }

    static func object(_ format: String, _ statement: IETF.RFC.`8949`.Value, _ data: [UInt8]) -> [UInt8] {
        written(
            .map([
                .init(key: .text("fmt"), value: .text(format)),
                .init(key: .text("attStmt"), value: statement),
                .init(key: .text("authData"), value: .bytes(data)),
            ])
        )
    }

    func register(
        format: String = "none",
        statement: IETF.RFC.`8949`.Value = .map([]),
        data: [UInt8]? = nil,
        relyingParty: W3C.WebAuthn.RelyingParty = party
    ) throws(W3C.WebAuthn.Error) -> W3C.WebAuthn.Credential {
        try W3C.WebAuthn.Registration.verify(
            clientDataJSON: clientData("webauthn.create"),
            attestationObject: Self.object(
                format,
                statement,
                data ?? self.data([.userPresent, .attestedCredentialData], attested: publicKey)
            ),
            challenge: Self.challenge,
            relyingParty: relyingParty
        )
    }

    func assert(
        _ data: [UInt8],
        credential: W3C.WebAuthn.Credential,
        members: String = "",
        relyingParty: W3C.WebAuthn.RelyingParty = party
    ) throws -> W3C.WebAuthn.Credential {
        let clientData = clientData("webauthn.get", members)
        return try W3C.WebAuthn.Assertion.verify(
            clientDataJSON: clientData,
            authenticatorData: data,
            signature: try signature(data, clientData),
            challenge: Self.challenge,
            relyingParty: relyingParty,
            credential: credential
        )
    }
}
