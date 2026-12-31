# w3c-webauthn

An independent implementation of W3C WebAuthn. Not affiliated with, endorsed by or certified by the W3C.

Use this package on a relying party's server to offer passkeys: write the options the browser needs, and verify what it sends back, for registration and for sign-in (W3C Web Authentication Level 3).

Class: standard.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €2,000 a year.

Besides its own tests, this package is covered by the public test data of Wycheproof.

## Install

- `.package(url: "https://github.com/rule-codes/w3c-webauthn", branch: "main")`
- `.product(name: "W3C WebAuthn", package: "w3c-webauthn")`

Module `Either` here has the same name as the one of pointfreeco/swift-prelude; to use both, write:

`.product(name: "Either", package: "swift-prelude", moduleAliases: ["Either": "PointFreeEither"])`

Module `Storage` here has the same name as the one of supabase/supabase-swift; to use both, write:

`.product(name: "Storage", package: "supabase-swift", moduleAliases: ["Storage": "SupabaseStorage"])`

Module `Tagged` here has the same name as the one of pointfreeco/swift-tagged; to use both, write:

`.product(name: "Tagged", package: "swift-tagged", moduleAliases: ["Tagged": "PointFreeTagged"])`

## Products

- `W3C WebAuthn` (library)

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### W3C_WebAuthn

- `W3C.WebAuthn` (enum)
- `W3C.WebAuthn.AAGUID` (struct)
- `W3C.WebAuthn.Assertion` (enum)
- `W3C.WebAuthn.AttestationObject` (struct)
- `W3C.WebAuthn.AttestedCredentialData` (struct)
- `W3C.WebAuthn.AuthenticationResponse` (struct)
- `W3C.WebAuthn.AuthenticatorData` (struct)
- `W3C.WebAuthn.AuthenticatorData.Options` (struct)
- `W3C.WebAuthn.ClientData` (struct)
- `W3C.WebAuthn.CreationOptions` (struct)
- `W3C.WebAuthn.CreationOptions.Error` (enum)
- `W3C.WebAuthn.Credential` (struct)
- `W3C.WebAuthn.CredentialDescriptor` (struct)
- `W3C.WebAuthn.Error` (enum)
- `W3C.WebAuthn.PublicKey` (enum)
- `W3C.WebAuthn.Registration` (enum)
- `W3C.WebAuthn.RegistrationResponse` (struct)
- `W3C.WebAuthn.RelatedOrigins` (struct)
- `W3C.WebAuthn.RelyingParty` (struct)
- `W3C.WebAuthn.RelyingParty.UserVerification` (enum)
- `W3C.WebAuthn.RequestOptions` (struct)
- `W3C.WebAuthn.RequestOptions.Error` (enum)
- `W3C.WebAuthn.Transport` (struct)
