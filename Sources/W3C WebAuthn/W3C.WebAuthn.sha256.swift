internal import Byte
internal import NIST_FIPS_180
import W3C

extension W3C.WebAuthn {

    static func sha256(_ bytes: borrowing RawSpan) -> [Byte] {
        NIST.FIPS.`180`.SHA256.digest(bytes).bytes
    }
}
