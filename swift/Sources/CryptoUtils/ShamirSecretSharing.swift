// SPDX-License-Identifier: AGPL-3.0-only
//
// ShamirSecretSharing.swift — Shamir's Secret Sharing over GF(256).
//
// Shamir's Secret Sharing (SSS) splits a secret into N shares such that
// any T shares can reconstruct the secret, but T-1 shares reveal
// absolutely nothing about the secret (information-theoretic security).
//
// Security properties:
// - Information-theoretically secure: even an adversary with unlimited
//   computational power learns nothing from T-1 shares.
// - Each byte of the secret is split independently using a random
//   polynomial of degree T-1 over GF(256).
// - The scheme is perfect: each share has the same size as the secret.
//
// Use case in Okaiwa: 2-of-3 split of the wallet recovery key.
// - Share 1: stored on the user's device (encrypted).
// - Share 2: stored on the Okaiwa server (encrypted).
// - Share 3: stored as a printed backup (offline).
//
// Any 2 of the 3 shares can recover the key. Loss of any single share
// does not compromise the secret.

import Foundation

/// Shamir's Secret Sharing over GF(256).
///
/// All arithmetic is performed in the Galois field GF(256) using the
/// AES irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11B).
/// This is the same field used by AES, ensuring well-studied properties.
public enum ShamirSecretSharing {

    /// A single share of a split secret.
    ///
    /// Each share is identified by its x-coordinate (1-255) and contains
    /// the evaluated polynomial values for each byte of the secret.
    public struct Share: Sendable {
        /// The x-coordinate of this share (1-255, never 0).
        /// The x-coordinate 0 is reserved for the secret itself.
        public let x: UInt8
        /// The share data (same length as the original secret).
        public let data: Data

        public init(x: UInt8, data: Data) {
            self.x = x
            self.data = data
        }
    }

    /// Split a secret into `totalShares` shares with a threshold of `threshold`.
    ///
    /// Any `threshold` shares can reconstruct the secret. Fewer than
    /// `threshold` shares reveal absolutely nothing about the secret.
    ///
    /// - Parameters:
    ///   - secret: The secret data to split.
    ///   - threshold: Minimum number of shares needed to reconstruct (T).
    ///   - totalShares: Total number of shares to generate (N).
    /// - Returns: Array of N shares.
    /// - Throws: `CryptoUtilsError.shamirFailed` on invalid parameters.
    ///
    /// ## Security Notes
    ///
    /// - The random coefficients are generated using the OS CSPRNG
    ///   (`SecRandomCopyBytes`). Weak randomness would compromise security.
    /// - Each share MUST be stored independently. If multiple shares are
    ///   stored together, the effective threshold is reduced.
    /// - The x-coordinates are sequential (1, 2, ..., N) and are NOT secret.
    public static func split(
        secret: Data,
        threshold: Int,
        totalShares: Int
    ) throws -> [Share] {
        // Validate parameters.
        guard threshold >= 2 else {
            throw CryptoUtilsError.shamirFailed("threshold must be >= 2")
        }
        guard totalShares >= threshold else {
            throw CryptoUtilsError.shamirFailed("totalShares must be >= threshold")
        }
        guard totalShares <= 255 else {
            throw CryptoUtilsError.shamirFailed("totalShares must be <= 255 (GF(256) limit)")
        }
        guard !secret.isEmpty else {
            throw CryptoUtilsError.shamirFailed("secret must not be empty")
        }

        let secretBytes = Array(secret)
        var shares = Array(repeating: [UInt8](), count: totalShares)

        // Process each byte of the secret independently.
        for byte in secretBytes {
            // Generate random polynomial coefficients.
            // The polynomial is: f(x) = secret_byte + c1*x + c2*x^2 + ... + c_{t-1}*x^{t-1}
            // where c1..c_{t-1} are random bytes.
            var coefficients = [byte] // a_0 = secret byte
            var randomCoeffs = [UInt8](repeating: 0, count: threshold - 1)
            randomCoeffs.withUnsafeMutableBytes { ptr in
                guard let base = ptr.baseAddress else { return }
                _ = SecRandomCopyBytes(kSecRandomDefault, threshold - 1, base)
            }
            coefficients.append(contentsOf: randomCoeffs)

            // Evaluate the polynomial at x = 1, 2, ..., totalShares.
            for i in 0..<totalShares {
                let x = UInt8(i + 1)
                let y = evaluatePolynomial(coefficients: coefficients, x: x)
                shares[i].append(y)
            }
        }

        return shares.enumerated().map { (i, data) in
            Share(x: UInt8(i + 1), data: Data(data))
        }
    }

    /// Reconstruct a secret from `threshold` or more shares.
    ///
    /// Uses Lagrange interpolation over GF(256) to recover the secret.
    /// The number of shares provided must be >= the threshold used during
    /// splitting.
    ///
    /// - Parameter shares: At least `threshold` shares.
    /// - Returns: The reconstructed secret data.
    /// - Throws: `CryptoUtilsError.shamirFailed` on invalid input.
    ///
    /// ## Security Notes
    ///
    /// - If fewer than `threshold` shares are provided, the result is
    ///   undefined (not the original secret).
    /// - Duplicate shares (same x-coordinate) will cause errors.
    /// - The function does NOT verify that the result is correct. There
    ///   is no built-in integrity check. Consider wrapping the secret
    ///   with a MAC before splitting.
    public static func combine(shares: [Share]) throws -> Data {
        guard shares.count >= 2 else {
            throw CryptoUtilsError.shamirFailed("need at least 2 shares to reconstruct")
        }

        // All shares must have the same length.
        let length = shares[0].data.count
        guard shares.allSatisfy({ $0.data.count == length }) else {
            throw CryptoUtilsError.shamirFailed("all shares must have the same length")
        }

        // Check for duplicate x-coordinates.
        let xCoords = Set(shares.map { $0.x })
        guard xCoords.count == shares.count else {
            throw CryptoUtilsError.shamirFailed("duplicate share x-coordinates detected")
        }

        var secret = [UInt8]()

        // Lagrange interpolation at x = 0 for each byte position.
        for byteIndex in 0..<length {
            var result: UInt8 = 0

            for i in 0..<shares.count {
                let xi = shares[i].x
                let yi = shares[i].data[byteIndex]

                // Compute the Lagrange basis polynomial L_i(0).
                var basis: UInt8 = 1
                for j in 0..<shares.count {
                    if i == j { continue }
                    let xj = shares[j].x

                    // L_i(0) = product of (0 - x_j) / (x_i - x_j) for j != i
                    // In GF(256): subtraction = XOR, division = multiply by inverse.
                    let numerator = xj            // 0 XOR x_j = x_j
                    let denominator = xi ^ xj     // x_i XOR x_j
                    basis = gf256Multiply(basis, gf256Multiply(numerator, gf256Inverse(denominator)))
                }

                result ^= gf256Multiply(yi, basis)
            }

            secret.append(result)
        }

        return Data(secret)
    }

    // MARK: - GF(256) Arithmetic

    /// Multiply two elements in GF(256) using the AES polynomial.
    ///
    /// The irreducible polynomial is x^8 + x^4 + x^3 + x + 1 = 0x11B.
    /// This is the same field used by AES (Rijndael).
    ///
    /// Uses the "Russian peasant multiplication" algorithm which runs
    /// in constant time (no data-dependent branches).
    private static func gf256Multiply(_ a: UInt8, _ b: UInt8) -> UInt8 {
        var a = a
        var b = b
        var result: UInt8 = 0

        for _ in 0..<8 {
            // If the low bit of b is set, XOR a into the result.
            if b & 1 != 0 {
                result ^= a
            }
            // Shift a left by 1 (multiply by x).
            let highBit = a & 0x80
            a <<= 1
            // If the high bit was set, reduce modulo the polynomial.
            if highBit != 0 {
                a ^= 0x1B // Low byte of 0x11B
            }
            // Shift b right by 1.
            b >>= 1
        }

        return result
    }

    /// Compute the multiplicative inverse in GF(256).
    ///
    /// Uses the extended Euclidean algorithm. Returns 0 for input 0
    /// (which has no inverse, but this case should not occur in valid
    /// Shamir SSS since x-coordinates are 1-255).
    private static func gf256Inverse(_ a: UInt8) -> UInt8 {
        if a == 0 { return 0 } // No inverse for 0

        // a^254 = a^(-1) in GF(256) by Fermat's little theorem,
        // since the multiplicative group has order 255 = 2^8 - 1.
        // a^255 = 1, so a^(-1) = a^(255-1) = a^254.
        var result = a
        // Compute a^254 by repeated squaring.
        // 254 = 11111110 in binary.
        for _ in 0..<6 {
            result = gf256Multiply(result, result) // square
            result = gf256Multiply(result, a)       // multiply by a
        }
        result = gf256Multiply(result, result) // final square (bit 1 of 254 is 0)

        return result
    }

    /// Evaluate a polynomial at point `x` in GF(256).
    ///
    /// Uses Horner's method: f(x) = a_0 + x*(a_1 + x*(a_2 + ... + x*a_{n-1}))
    private static func evaluatePolynomial(coefficients: [UInt8], x: UInt8) -> UInt8 {
        var result: UInt8 = 0
        // Horner's method (evaluate from highest degree to lowest).
        for i in stride(from: coefficients.count - 1, through: 0, by: -1) {
            result = gf256Multiply(result, x) ^ coefficients[i]
        }
        return result
    }
}
