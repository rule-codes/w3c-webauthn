public import W3C

extension W3C.WebAuthn.RequestOptions {

    @frozen public enum Error: Swift.Error, Hashable {

        case challenge

        case timeout
    }
}
