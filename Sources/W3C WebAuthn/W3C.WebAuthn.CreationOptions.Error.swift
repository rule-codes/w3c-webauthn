public import W3C

extension W3C.WebAuthn.CreationOptions {

    @frozen public enum Error: Swift.Error, Hashable {

        case userID

        case challenge

        case timeout
    }
}
