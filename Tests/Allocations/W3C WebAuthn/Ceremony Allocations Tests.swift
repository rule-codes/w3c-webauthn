#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import Byte
    import Testing
    import W3C_WebAuthn

    extension Allocations {
        static func bytes(_ hex: String) -> [UInt8] {
            let digits = Array(hex.utf8)
            func value(_ digit: UInt8) -> UInt8 {
                digit <= UInt8(ascii: "9") ? digit - UInt8(ascii: "0") : digit - UInt8(ascii: "a") + 10
            }
            return stride(from: 0, to: digits.count, by: 2).map { value(digits[$0]) << 4 | value(digits[$0 + 1]) }
        }

        static let party = W3C.WebAuthn.RelyingParty(
            id: "example.org",
            name: "Example",
            origins: ["https://example.org"],
            userVerification: .preferred,
            allowsCrossOrigin: true,
            topOrigins: ["https://example.com"]
        )

        static let registrationChallenge = [Byte](bitPatterns: bytes("00c30fb78531c464d2b6771dab8d7b603c01162f2fa486bea70f283ae556e130"))

        static let registrationClientData = bytes(
            "7b2274797065223a22776562617574686e2e637265617465222c226368616c6c656e6765223a22414d4d507434557878475453746e6364713431375944774246"
                + "6938767049612d7077386f4f755657345441222c226f726967696e223a2268747470733a2f2f6578616d706c652e6f7267222c2263726f73734f726967696e22"
                + "3a66616c73652c22657874726144617461223a22636c69656e74446174614a534f4e206d617920626520657874656e6465642077697468206164646974696f6e"
                + "616c206669656c647320696e20746865206675747572652c207375636820617320746869733a20426b5165446a646354427258426941774a544c453551227d"
        )

        static let attestationObject = bytes(
            "a363666d74646e6f6e656761747453746d74a068617574684461746158a4bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b55900"
                + "0000008446ccb9ab1db374750b2367ff6f3a1f0020f91f391db4c9b2fde0ea70189cba3fb63f579ba6122b33ad94ff3ec330084be4a5010203262001215820af"
                + "efa16f97ca9b2d23eb86ccb64098d20db90856062eb249c33a9b672f26df61225820930a56b87a2fca66334b03458abf879717c12cc68ed73290af2e2664796b"
                + "9220"
        )

        static let key = bytes(
            "a5010203262001215820afefa16f97ca9b2d23eb86ccb64098d20db90856062eb249c33a9b672f26df61225820930a56b87a2fca66334b03458abf879717c12c"
                + "c68ed73290af2e2664796b9220"
        )

        static let publicKeyBytes = [Byte](bitPatterns: key)

        static let authenticationChallenge = [Byte](bitPatterns: bytes("39c0e7521417ba54d43e8dc95174f423dee9bf3cd804ff6d65c857c9abf4d408"))

        static let authenticationClientData = bytes(
            "7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a224f63446e55685158756c5455506f334a5558543049393770767a7a59"
                + "425039745a63685879617630314167222c226f726967696e223a2268747470733a2f2f6578616d706c652e6f7267222c2263726f73734f726967696e223a6661"
                + "6c73657d"
        )

        static let authenticatorData = bytes("bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b51900000000")

        static let signature = [Byte](
            bitPatterns: bytes(
                "3046022100f50a4e2e4409249c4a853ba361282f09841df4dd4547a13a87780218deffcd380221008480ac0f0b93538174f575bf11a1dd5d78c6e486013f937295ea13653e331e87"
            )
        )

        static let credential: W3C.WebAuthn.Credential? = {
            do {
                return try W3C.WebAuthn.Registration.verify(
                    clientDataJSON: registrationClientData,
                    attestationObject: attestationObject,
                    challenge: registrationChallenge,
                    relyingParty: party
                )
            } catch {
                return nil
            }
        }()

        @Test
        func `W3C.WebAuthn.ClientData.init(json:) parses the client data JSON`() {
            Self.record("W3C.WebAuthn.ClientData.init(json:)", expected: 14) {
                do { Benchmark.consume(try W3C.WebAuthn.ClientData(json: Self.registrationClientData)) } catch {}
            }
        }

        @Test
        func `W3C.WebAuthn.AttestationObject.init(_:) decodes the CBOR object`() {
            Self.record("W3C.WebAuthn.AttestationObject.init(_:)", expected: 14) {
                do { Benchmark.consume(try W3C.WebAuthn.AttestationObject(Self.attestationObject)) } catch {}
            }
        }

        @Test
        func `W3C.WebAuthn.PublicKey.init(cose:algorithms:) decodes the COSE key`() {
            Self.record("W3C.WebAuthn.PublicKey.init(cose:algorithms:)", expected: 7) {
                do { Benchmark.consume(try W3C.WebAuthn.PublicKey(cose: Self.publicKeyBytes, algorithms: Self.party.algorithms)) } catch {}
            }
        }

        @Test
        func `W3C.WebAuthn.Registration.verify checks a registration`() {
            Self.record("W3C.WebAuthn.Registration.verify(clientDataJSON:attestationObject:challenge:relyingParty:)", expected: 30) {
                do {
                    Benchmark.consume(
                        try W3C.WebAuthn.Registration.verify(
                            clientDataJSON: Self.registrationClientData,
                            attestationObject: Self.attestationObject,
                            challenge: Self.registrationChallenge,
                            relyingParty: Self.party
                        )
                    )
                } catch {}
            }
        }

        @Test
        func `W3C.WebAuthn.Assertion.verify checks an assertion`() {
            guard let credential = Self.credential else { return }
            // swift-format-ignore
            Self.record("W3C.WebAuthn.Assertion.verify(clientDataJSON:authenticatorData:signature:challenge:relyingParty:credential:)", expected: 31) {
                do {
                    Benchmark.consume(
                        try W3C.WebAuthn.Assertion.verify(
                            clientDataJSON: Self.authenticationClientData,
                            authenticatorData: Self.authenticatorData,
                            signature: Self.signature,
                            challenge: Self.authenticationChallenge,
                            relyingParty: Self.party,
                            credential: credential
                        )
                    )
                } catch {}
            }
        }

        static let related = W3C.WebAuthn.RelatedOrigins(origins: ["https://example.org", "https://example.com"])

        @Test
        func `W3C.WebAuthn.RelatedOrigins.json encodes the sorted origins`() {
            Self.record("W3C.WebAuthn.RelatedOrigins.json", expected: 5) { Benchmark.consume(Self.related.json) }
        }

        @Test
        func `W3C.WebAuthn.AAGUID.init(hex:) keeps sixteen bytes`() {
            Self.record("W3C.WebAuthn.AAGUID.init(hex:)", expected: 1) {
                Benchmark.consume(W3C.WebAuthn.AAGUID(hex: "8446ccb9-ab1d-b374-750b-2367ff6f3a1f"))
            }
        }

        static let creation: W3C.WebAuthn.CreationOptions? = {
            do {
                return try W3C.WebAuthn.CreationOptions(
                    relyingParty: party,
                    userID: [1, 2, 3],
                    userName: "ada",
                    userDisplayName: "Ada",
                    challenge: registrationChallenge
                )
            } catch {
                return nil
            }
        }()

        static let request: W3C.WebAuthn.RequestOptions? = {
            do {
                return try W3C.WebAuthn.RequestOptions(relyingParty: party, challenge: authenticationChallenge)
            } catch {
                return nil
            }
        }()

        @Test
        func `W3C.WebAuthn.CreationOptions.init checks its limits without an allocation`() {
            // swift-format-ignore
            Self.record("W3C.WebAuthn.CreationOptions.init(relyingParty:userID:userName:userDisplayName:challenge:timeout:excludeCredentials:)", expected: 0) {
                do {
                    Benchmark.consume(
                        try W3C.WebAuthn.CreationOptions(
                            relyingParty: Self.party,
                            userID: Self.authenticatorData,
                            userName: "ada",
                            userDisplayName: "Ada",
                            challenge: Self.registrationChallenge
                        )
                    )
                } catch {}
            }
        }

        @Test
        func `W3C.WebAuthn.CreationOptions.json encodes the options`() {
            guard let creation = Self.creation else { return }
            Self.record("W3C.WebAuthn.CreationOptions.json", expected: 14) { Benchmark.consume(creation.json) }
        }

        @Test
        func `W3C.WebAuthn.RequestOptions.init checks its limits without an allocation`() {
            Self.record("W3C.WebAuthn.RequestOptions.init(relyingParty:challenge:timeout:allowCredentials:)", expected: 0) {
                do {
                    Benchmark.consume(try W3C.WebAuthn.RequestOptions(relyingParty: Self.party, challenge: Self.authenticationChallenge))
                } catch {}
            }
        }

        @Test
        func `W3C.WebAuthn.RequestOptions.json encodes the options`() {
            guard let request = Self.request else { return }
            Self.record("W3C.WebAuthn.RequestOptions.json", expected: 6) { Benchmark.consume(request.json) }
        }

        static let publicKey: W3C.WebAuthn.PublicKey? = {
            do {
                return try W3C.WebAuthn.PublicKey(cose: publicKeyBytes)
            } catch {
                return nil
            }
        }()

        static let coseKey: IETF.RFC.`9052`.Key? = {
            do {
                return try IETF.RFC.`9052`.Key(decoding: key)
            } catch {
                return nil
            }
        }()

        static let parsedClientData: W3C.WebAuthn.ClientData? = {
            do {
                return try W3C.WebAuthn.ClientData(json: authenticationClientData)
            } catch {
                return nil
            }
        }()

        @Test
        func `W3C.WebAuthn.PublicKey.init(_:algorithms:) takes a decoded COSE key`() throws {
            let coseKey = try #require(Self.coseKey)
            Self.record("W3C.WebAuthn.PublicKey.init(_:algorithms:)", expected: 0) {
                do { Benchmark.consume(try W3C.WebAuthn.PublicKey(coseKey)) } catch {}
            }
        }

        @Test
        func `W3C.WebAuthn.PublicKey.algorithm names the algorithm without an allocation`() throws {
            let publicKey = try #require(Self.publicKey)
            Self.record("W3C.WebAuthn.PublicKey.algorithm", expected: 0) { Benchmark.consume(publicKey.algorithm) }
        }

        @Test
        func `W3C.WebAuthn.PublicKey.isValidSignature(_:for:) checks a signature`() throws {
            let publicKey = try #require(Self.publicKey)
            let message = [Byte](bitPatterns: Self.authenticatorData) + (try #require(Self.parsedClientData)).hash
            #expect(publicKey.isValidSignature(Self.signature, for: message))
            Self.record("W3C.WebAuthn.PublicKey.isValidSignature(_:for:)", expected: 8) {
                Benchmark.consume(publicKey.isValidSignature(Self.signature, for: message))
            }
        }

        @Test
        func `W3C.WebAuthn.ClientData.hash digests the JSON`() throws {
            let clientData = try #require(Self.parsedClientData)
            Self.record("W3C.WebAuthn.ClientData.hash", expected: 1) { Benchmark.consume(clientData.hash) }
        }
    }
#endif
