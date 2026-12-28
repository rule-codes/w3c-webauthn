internal import ASCII
internal import Byte
internal import IETF_RFC_4648
import W3C

extension W3C.WebAuthn {

    enum Base64URL {}
}

extension W3C.WebAuthn.Base64URL {

    static func encode(_ bytes: [Byte]) -> String {
        let codes = IETF.RFC.`4648`.Base64.URL.encode(bytes, padding: .omitted)
        return String(decoding: codes.map { $0.underlying }, as: UTF8.self)
    }

    static func decode(_ string: String) -> [Byte]? {
        guard !string.contains("=") else { return nil }
        return IETF.RFC.`4648`.Base64.URL.decode(string, strictness: .strict)
    }

    static func patterns(_ string: String) -> [UInt8]? {
        decode(string).map([UInt8].init(bitPatterns:))
    }
}
