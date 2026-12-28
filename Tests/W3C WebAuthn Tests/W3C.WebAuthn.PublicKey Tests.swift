import Byte
import Testing
import W3C_WebAuthn

@Suite
struct `W3C.WebAuthn.PublicKey Tests` {
    static func bytes(_ curve: IETF.RFC.`9053`.Curve, x: [UInt8], y: IETF.RFC.`9053`.EC2.PublicKey.Y, algorithm: IETF.RFC.`9053`.Algorithm?) -> [Byte] {
        [Byte](bitPatterns: IETF.RFC.`8949`.encode(IETF.RFC.`9053`.EC2.PublicKey(curve: curve, x: x, y: y).value(algorithm: algorithm)))
    }

    @Test
    func `a key is of an algorithm that the relying party accepts and this package verifies`() throws {
        let key = try Authenticator().key.publicKey
        for algorithm: IETF.RFC.`9053`.Algorithm? in [nil, .es384] {
            #expect(throws: W3C.WebAuthn.Error.algorithm) {
                try W3C.WebAuthn.PublicKey(cose: Self.bytes(.p256, x: key.x, y: .coordinate(key.y), algorithm: algorithm))
            }
        }
        let bytes = Self.bytes(.p256, x: key.x, y: .coordinate(key.y), algorithm: .es256)
        #expect(throws: W3C.WebAuthn.Error.algorithm) { try W3C.WebAuthn.PublicKey(cose: bytes, algorithms: [.es384]) }
        #expect(throws: W3C.WebAuthn.Error.algorithm) {
            try W3C.WebAuthn.PublicKey(cose: Self.bytes(.p256, x: key.x, y: .coordinate(key.y), algorithm: .es384), algorithms: [.es256, .es384])
        }
        #expect(try W3C.WebAuthn.PublicKey(cose: bytes) == .es256(key))
    }

    @Test
    func `a key that is not an uncompressed point of P-256 is refused`() throws {
        let key = try Authenticator().key.publicKey
        let wrong: [[Byte]] = [
            [],
            Self.bytes(.p256, x: Array(key.x.dropLast()), y: .coordinate(key.y), algorithm: .es256),
            Self.bytes(.p256, x: key.x, y: .sign(true), algorithm: .es256),
            Self.bytes(.p256, x: key.x, y: .coordinate(key.x), algorithm: .es256),
            Self.bytes(.p384, x: key.x + key.x.prefix(16), y: .coordinate(key.y + key.y.prefix(16)), algorithm: .es256),
        ]
        for bytes in wrong {
            #expect(throws: W3C.WebAuthn.Error.publicKey) { try W3C.WebAuthn.PublicKey(cose: bytes) }
        }
    }
}
