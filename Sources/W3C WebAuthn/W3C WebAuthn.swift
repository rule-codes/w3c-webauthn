public import W3C

extension W3C {
    @frozen public enum WebAuthn {}
}

extension W3C.WebAuthn {

    static func milliseconds(_ duration: Duration) -> Int {
        precondition(duration >= .zero, "a timeout is not negative")
        let (seconds, attoseconds) = duration.components
        return Int(seconds) * 1_000 + Int(attoseconds / 1_000_000_000_000_000)
    }
}
