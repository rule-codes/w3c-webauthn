internal import Byte
internal import NIST_FIPS_180_4
import W3C

extension W3C.WebAuthn {

    static func sha256(_ bytes: borrowing RawSpan) -> [UInt8] {
        let digest = NIST.FIPS.`180`.`4`.SHA256.digest(bytes)
        let span = digest.span
        var result: [UInt8] = []
        result.reserveCapacity(span.count)
        for index in span.indices { result.append(span[index].underlying) }
        return result
    }
}
