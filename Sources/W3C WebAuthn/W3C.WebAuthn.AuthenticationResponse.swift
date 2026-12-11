public import IETF_RFC_8259
public import W3C

extension W3C.WebAuthn {

    @frozen public struct AuthenticationResponse: Sendable, Hashable {

        public let id: [UInt8]

        public let clientDataJSON: [UInt8]

        public let authenticatorData: [UInt8]

        public let signature: [UInt8]

        public let userHandle: [UInt8]?

        public init(_ value: IETF.RFC.`8259`.Value) throws(W3C.WebAuthn.Error) {
            guard value["type"]?.string == "public-key",
                let id = value["rawId"]?.string.flatMap(W3C.WebAuthn.Base64URL.decode),
                let response = value["response"],
                let clientDataJSON = response["clientDataJSON"]?.string.flatMap(W3C.WebAuthn.Base64URL.decode),
                let authenticatorData = response["authenticatorData"]?.string.flatMap(W3C.WebAuthn.Base64URL.decode),
                let signature = response["signature"]?.string.flatMap(W3C.WebAuthn.Base64URL.decode)
            else { throw .response }
            let userHandle: [UInt8]?
            switch response["userHandle"] {
            case nil, .null?: userHandle = nil

            case .string(let text)?:
                guard let decoded = W3C.WebAuthn.Base64URL.decode(text) else { throw .response }
                userHandle = decoded

            default: throw .response
            }
            self.id = id
            self.clientDataJSON = clientDataJSON
            self.authenticatorData = authenticatorData
            self.signature = signature
            self.userHandle = userHandle
        }
    }
}
