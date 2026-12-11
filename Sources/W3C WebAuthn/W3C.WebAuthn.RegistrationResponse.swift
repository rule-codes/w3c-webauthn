public import IETF_RFC_8259
public import W3C

extension W3C.WebAuthn {

    @frozen public struct RegistrationResponse: Sendable, Hashable {

        public let id: [UInt8]

        public let clientDataJSON: [UInt8]

        public let attestationObject: [UInt8]

        public let transports: [Transport]

        public init(_ value: IETF.RFC.`8259`.Value) throws(W3C.WebAuthn.Error) {
            guard value["type"]?.string == "public-key",
                let id = value["rawId"]?.string.flatMap(W3C.WebAuthn.Base64URL.decode),
                let response = value["response"],
                let clientDataJSON = response["clientDataJSON"]?.string.flatMap(W3C.WebAuthn.Base64URL.decode),
                let attestationObject = response["attestationObject"]?.string.flatMap(W3C.WebAuthn.Base64URL.decode)
            else { throw .response }
            self.id = id
            self.clientDataJSON = clientDataJSON
            self.attestationObject = attestationObject
            self.transports = (response["transports"]?.array.map(Array.init) ?? []).compactMap { item in
                item.string.map(Transport.init(rawValue:))
            }
        }
    }
}
