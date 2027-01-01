// swift-tools-version: 6.4

import PackageDescription

let package = Package(
    name: "w3c-webauthn",
    platforms: [
        .macOS(.v27),
        .iOS(.v27),
        .tvOS(.v27),
        .watchOS(.v27),
        .visionOS(.v27),
    ],
    products: [
        .library(name: "W3C WebAuthn", targets: ["W3C WebAuthn"])
    ],
    dependencies: [
        .package(url: "https://github.com/rule-codes/random", branch: "main"),
        .package(url: "https://github.com/rule-codes/product", branch: "main", traits: ["Macro"]),
        .package(url: "https://github.com/rule-codes/w3c-publications", branch: "main"),
        .package(
            url: "https://github.com/rule-codes/ietf-rfc-9053",
            branch: "main"
        ),
        .package(
            url: "https://github.com/rule-codes/ietf-rfc-8259",
            branch: "main"
        ),
        .package(
            url: "https://github.com/rule-codes/ietf-rfc-4648",
            branch: "main"
        ),
        .package(
            url: "https://github.com/rule-codes/iso-8824-1",
            branch: "main"
        ),
        .package(
            url: "https://github.com/rule-codes/iso-8825-1",
            branch: "main"
        ),
        .package(
            url: "https://github.com/rule-codes/nist-fips-186",
            branch: "main"
        ),
        .package(
            url: "https://github.com/rule-codes/nist-fips-180",
            branch: "main"
        ),
        .package(
            url: "https://github.com/rule-codes/byte",
            branch: "main"
        ),
        .package(
            url: "https://github.com/rule-codes/ascii",
            branch: "main"
        ),
        .package(url: "https://github.com/rule-codes/standard-library-extensions", branch: "main"),
    ],
    targets: [
        .target(
            name: "W3C WebAuthn",
            dependencies: [
                .product(name: "W3C", package: "w3c-publications"),
                .product(name: "IETF RFC 9053", package: "ietf-rfc-9053"),
                .product(name: "IETF RFC 8259", package: "ietf-rfc-8259"),
                .product(name: "IETF RFC 4648", package: "ietf-rfc-4648"),
                .product(name: "ISO 8824-1", package: "iso-8824-1"),
                .product(name: "ISO 8825-1", package: "iso-8825-1"),
                .product(name: "NIST FIPS 186", package: "nist-fips-186"),
                .product(name: "NIST FIPS 180", package: "nist-fips-180"),
                .product(name: "Byte", package: "byte"),
                .product(name: "ASCII", package: "ascii"),
                .product(name: "Product Macro", package: "product"),
            ]
        ),
        .testTarget(
            name: "W3C WebAuthn Tests",
            dependencies: [
                .target(name: "W3C WebAuthn"),
                .product(name: "Byte", package: "byte"),
                .product(name: "IETF RFC 8259", package: "ietf-rfc-8259"),
                .product(name: "Random", package: "random"),
                .product(name: "Standard Library Extensions Test Support", package: "standard-library-extensions"),
            ]
        ),
    ],
    swiftLanguageModes: [.v6]
)

for target in package.targets where ![.system, .binary, .plugin, .macro].contains(target.type) {
    target.swiftSettings =
        (target.swiftSettings ?? []) + [
            .strictMemorySafety(),
            .enableUpcomingFeature("ExistentialAny"),
            .enableUpcomingFeature("InternalImportsByDefault"),
            .enableUpcomingFeature("MemberImportVisibility"),
            .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
            .enableUpcomingFeature("InferIsolatedConformances"),
            .enableExperimentalFeature("Lifetimes"),
            .treatAllWarnings(as: .error),
        ]
}
