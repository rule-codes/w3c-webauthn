public import W3C

extension W3C {
    public enum WebAuthn {}
}

extension W3C.WebAuthn {

    static func milliseconds(_ duration: Duration) -> UInt32? {
        guard duration >= .zero, duration <= .milliseconds(UInt32.max) else { return nil }
        let (seconds, attoseconds) = duration.components
        return UInt32(truncatingIfNeeded: seconds &* 1_000 &+ attoseconds / 1_000_000_000_000_000)
    }
}
