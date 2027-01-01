import Random
import Standard_Library_Extensions_Test_Support
import Testing
import W3C_WebAuthn

extension Random.Splitmix64 {
    mutating func bytes(upTo limit: Int) -> [UInt8] {
        (0..<Int.random(in: 0...limit, using: &self)).map { _ in UInt8.random(in: .min ... .max, using: &self) }
    }

    mutating func mutate(_ bytes: [UInt8]) -> [UInt8] {
        var bytes = bytes
        for _ in 0..<Int.random(in: 1...4, using: &self) {
            switch Int.random(in: 0..<4, using: &self) {
            case 0 where !bytes.isEmpty:
                bytes[Int.random(in: bytes.indices, using: &self)] = UInt8.random(in: .min ... .max, using: &self)

            case 1 where !bytes.isEmpty:
                bytes.removeLast(Int.random(in: 1...bytes.count, using: &self))

            case 2:
                bytes.insert(UInt8.random(in: .min ... .max, using: &self), at: Int.random(in: 0...bytes.count, using: &self))

            default:
                bytes += [0xff, 0xff, 0xff, 0xff]
            }
        }
        return bytes
    }
}

@Suite(.hang)
struct `Fuzz Tests` {
    static let rounds = 20_000

    @Test
    func `random bytes never crash the authenticator data, attestation object or client data readers`() {
        var random = Random.Splitmix64(seed: 0x5eed)
        var refused = 0
        for _ in 0..<Self.rounds {
            let bytes = random.bytes(upTo: 300)
            do { _ = try W3C.WebAuthn.AuthenticatorData(bytes) } catch { refused += 1 }
            do { _ = try W3C.WebAuthn.AttestationObject(bytes) } catch {}
            do { _ = try W3C.WebAuthn.ClientData(json: bytes) } catch {}
        }
        #expect(refused > Self.rounds * 9 / 10)
    }

    @Test(arguments: Example.all)
    func `mutated examples are read or refused, never crash`(_ vector: Example.Vector) {
        var random = Random.Splitmix64(seed: 0xfacade)
        let sources: [[UInt8]] = [hex(vector.attestationObject), hex(vector.authenticatorData), hex(vector.registrationClientDataJSON)]
        for _ in 0..<Self.rounds / 4 {
            do { _ = try W3C.WebAuthn.AttestationObject(random.mutate(sources[0])) } catch {}
            do { _ = try W3C.WebAuthn.AuthenticatorData(random.mutate(sources[1])) } catch {}
            do { _ = try W3C.WebAuthn.ClientData(json: random.mutate(sources[2])) } catch {}
        }
    }
}
