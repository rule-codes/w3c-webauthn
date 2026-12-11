public import W3C

extension W3C.WebAuthn {

    @frozen public struct AttestationObject: Sendable, Hashable {

        public let format: String

        public let statement: [IETF.RFC.`8949`.Pair]

        public let authenticatorData: AuthenticatorData

        public init(_ bytes: [UInt8]) throws(W3C.WebAuthn.Error) {
            let value: IETF.RFC.`8949`.Value
            do {
                value = try IETF.RFC.`8949`.decode(bytes)
            } catch {
                throw .attestationObject
            }
            guard let format = value["fmt"]?.text,
                let statement = value["attStmt"]?.map,
                let authenticatorData = value["authData"]?.bytes
            else { throw .attestationObject }
            self.format = format
            self.statement = statement
            self.authenticatorData = try AuthenticatorData(authenticatorData)
        }
    }
}
