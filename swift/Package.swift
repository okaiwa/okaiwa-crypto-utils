// swift-tools-version: 5.9
// SPDX-License-Identifier: AGPL-3.0-only
//
// Okaiwa Crypto Utils — Swift Package Manager configuration.
// Uses Apple CryptoKit for AES-256-GCM and PBKDF2.

import PackageDescription

let package = Package(
    name: "CryptoUtils",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "CryptoUtils",
            targets: ["CryptoUtils"]
        ),
    ],
    targets: [
        .target(
            name: "CryptoUtils",
            dependencies: [],
            path: "Sources/CryptoUtils"
        ),
        .testTarget(
            name: "CryptoUtilsTests",
            dependencies: ["CryptoUtils"]
        ),
    ]
)
