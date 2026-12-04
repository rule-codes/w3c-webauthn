public import W3C

/// W3C Web Authentication Level 3: what a relying party sends to the browser and how it verifies what comes back.
///
/// Values and checks only. Storing challenges and credentials, and finding a credential by its ID, is the
/// relying party's.
extension W3C {
    public enum WebAuthn {}
}

extension W3C.WebAuthn {

    /// A timeout in whole milliseconds, the unit of the `timeout` member; a part of a millisecond is dropped.
    static func milliseconds(_ duration: Duration) -> Int {
        precondition(duration >= .zero, "a timeout is not negative")
        let (seconds, attoseconds) = duration.components
        return Int(seconds) * 1_000 + Int(attoseconds / 1_000_000_000_000_000)
    }
}
