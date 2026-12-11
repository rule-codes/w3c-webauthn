internal import ISO_8824
internal import ISO_8825
public import W3C

extension W3C.WebAuthn {

    @frozen public enum PublicKey: Sendable, Hashable {

        case es256(NIST.FIPS.`186`.`5`.ECDSA.P256.PublicKey)
    }
}

extension W3C.WebAuthn.PublicKey {

    public init(_ key: IETF.RFC.`9052`.Key, algorithms: [IETF.RFC.`9053`.Algorithm] = [.es256]) throws(W3C.WebAuthn.Error) {
        guard let value = key.algorithm,
            let algorithm = IETF.RFC.`9053`.Algorithm(value),
            algorithms.contains(algorithm)
        else { throw .algorithm }
        switch algorithm {
        case .es256:
            let ec2: IETF.RFC.`9053`.EC2.PublicKey
            do {
                ec2 = try IETF.RFC.`9053`.EC2.PublicKey(key)
            } catch {
                throw .publicKey
            }
            guard ec2.curve == .p256, case .coordinate(let y) = ec2.y else { throw .publicKey }
            do {
                self = .es256(try NIST.FIPS.`186`.`5`.ECDSA.P256.PublicKey(x: ec2.x, y: y))
            } catch {
                throw .publicKey
            }

        default:
            throw .algorithm
        }
    }

    public init(cose bytes: [UInt8], algorithms: [IETF.RFC.`9053`.Algorithm] = [.es256]) throws(W3C.WebAuthn.Error) {
        let key: IETF.RFC.`9052`.Key
        do {
            key = try IETF.RFC.`9052`.Key(decoding: bytes)
        } catch {
            throw .publicKey
        }
        try self.init(key, algorithms: algorithms)
    }

    public var algorithm: IETF.RFC.`9053`.Algorithm {
        switch self {
        case .es256: .es256
        }
    }

    public func isValidSignature(_ signature: [UInt8], for message: [UInt8]) -> Bool {
        switch self {
        case .es256(let key):
            guard let decoded = Self.ecdsaSignature(der: signature) else { return false }
            return key.isValidSignature(decoded, for: message)
        }
    }

    static func ecdsaSignature(der bytes: [UInt8]) -> NIST.FIPS.`186`.`5`.ECDSA.P256.Signature? {
        do {
            let node = try ISO.`8825`.DER.parse(bytes)
            let (r, s) = try ISO.`8825`.DER.sequence(node, identifier: .sequence) {
                (nodes: inout ISO.`8825`.Node.Collection.Iterator) throws(ISO.`8824`.Error) -> (ArraySlice<UInt8>, ArraySlice<UInt8>) in
                let r = try ArraySlice<UInt8>(derEncoded: &nodes)
                let s = try ArraySlice<UInt8>(derEncoded: &nodes)
                return (r, s)
            }
            return try NIST.FIPS.`186`.`5`.ECDSA.P256.Signature(r: Array(r), s: Array(s))
        } catch {
            return nil
        }
    }
}
