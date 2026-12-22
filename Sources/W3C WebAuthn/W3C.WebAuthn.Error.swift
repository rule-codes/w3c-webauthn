public import W3C

extension W3C.WebAuthn {

    @frozen public enum Error: Swift.Error, Equatable {

        case response

        case clientData

        case type(String)

        case challenge

        case origin(String)

        case crossOrigin

        case attestationObject

        case authenticatorData

        case relyingPartyID

        case userPresence

        case userVerification

        case backupState

        case attestedCredentialData

        case credentialID

        case algorithm

        case publicKey

        case attestationFormat(String)

        case attestationStatement

        case signature

        case counter(stored: UInt32, received: UInt32)
    }
}

extension W3C.WebAuthn.Error: Swift.Hashable {}
