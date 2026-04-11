// SPDX-License-Identifier: AGPL-3.0-only
//
// PBKDF2.swift — PBKDF2-HMAC-SHA256 key derivation.
//
// PBKDF2 (Password-Based Key Derivation Function 2) applies a
// pseudorandom function (HMAC-SHA256) iteratively to derive a key
// from a password and salt.
//
// Security properties:
// - Iteration count (100,000) makes brute-force attacks computationally
//   expensive. Each password guess requires 100,000 HMAC operations.
// - Salt prevents precomputation attacks (rainbow tables).
// - HMAC-SHA256 provides 256-bit security.
//
// Primary use case in Okaiwa: deriving a hash from phone numbers for
// contact discovery without exposing the raw phone number.
//
// Note: For password hashing, prefer Argon2id (memory-hard). PBKDF2 is
// used here specifically for phone number hashing where Argon2's memory
// requirements would be prohibitive for batch operations.

import CommonCrypto
import Foundation

/// PBKDF2-HMAC-SHA256 key derivation.
///
/// Uses Apple's CommonCrypto implementation (hardware-accelerated on
/// Apple Silicon). No custom cryptography.
public enum PBKDF2 {

    /// Default iteration count.
    ///
    /// 100,000 iterations per OWASP 2024 recommendations for PBKDF2-SHA256.
    /// This makes each key derivation take ~100ms on modern hardware,
    /// providing adequate brute-force resistance for phone number hashing.
    public static let defaultIterations: UInt32 = 100_000

    /// Derive a key using PBKDF2-HMAC-SHA256.
    ///
    /// - Parameters:
    ///   - password: The input data (e.g. UTF-8 encoded phone number).
    ///   - salt: A random salt (minimum 16 bytes recommended).
    ///   - iterations: Number of HMAC iterations (default: 100,000).
    ///   - keyLength: Output key length in bytes (default: 32 for 256 bits).
    /// - Returns: The derived key bytes.
    /// - Throws: `CryptoUtilsError.pbkdf2Failed` on failure.
    ///
    /// ## Security Notes
    ///
    /// - **Salt**: must be at least 16 bytes of cryptographically random data.
    ///   For phone number hashing, the salt should be server-provided and
    ///   consistent across clients.
    /// - **Iterations**: 100,000 is the OWASP 2024 minimum for PBKDF2-SHA256.
    ///   Increase if your hardware/latency budget allows.
    /// - **Output**: suitable as an AES key, HMAC key, or opaque hash.
    public static func deriveKey(
        password: Data,
        salt: Data,
        iterations: UInt32 = defaultIterations,
        keyLength: Int = 32
    ) throws -> Data {
        guard !password.isEmpty else {
            throw CryptoUtilsError.pbkdf2Failed("password must not be empty")
        }
        guard salt.count >= 8 else {
            throw CryptoUtilsError.pbkdf2Failed("salt must be at least 8 bytes (16+ recommended)")
        }
        guard keyLength > 0 && keyLength <= 64 else {
            throw CryptoUtilsError.pbkdf2Failed("key length must be 1-64 bytes")
        }

        var derivedKey = Data(count: keyLength)

        let status = derivedKey.withUnsafeMutableBytes { derivedPtr in
            password.withUnsafeBytes { passwordPtr in
                salt.withUnsafeBytes { saltPtr in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        // Password
                        passwordPtr.baseAddress?.assumingMemoryBound(to: Int8.self),
                        passwordPtr.count,
                        // Salt
                        saltPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        saltPtr.count,
                        // PRF: HMAC-SHA256
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        iterations,
                        // Output
                        derivedPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        keyLength
                    )
                }
            }
        }

        guard status == kCCSuccess else {
            throw CryptoUtilsError.pbkdf2Failed(
                "CCKeyDerivationPBKDF failed with status \(status)"
            )
        }

        return derivedKey
    }

    /// Hash a phone number for privacy-preserving contact discovery.
    ///
    /// Produces a deterministic hash of the phone number that can be
    /// compared server-side without exposing the raw number.
    ///
    /// - Parameters:
    ///   - phoneNumber: The E.164 formatted phone number (e.g. "+14155550100").
    ///   - salt: Server-provided salt for the hashing operation.
    /// - Returns: 32-byte hash of the phone number.
    /// - Throws: `CryptoUtilsError.pbkdf2Failed` on failure.
    ///
    /// ## Privacy Notes
    ///
    /// - The phone number space is small (~10^10 for US numbers), so the
    ///   hash alone is NOT sufficient for privacy. The server must also
    ///   implement rate limiting and access controls.
    /// - The salt should be kept secret on the server side.
    /// - 100,000 iterations make offline enumeration of the entire phone
    ///   space computationally expensive (~11.5 days on a single core).
    public static func hashPhoneNumber(
        phoneNumber: String,
        salt: Data
    ) throws -> Data {
        guard let phoneData = phoneNumber.data(using: .utf8) else {
            throw CryptoUtilsError.pbkdf2Failed("phone number is not valid UTF-8")
        }
        return try deriveKey(password: phoneData, salt: salt)
    }

    /// Generate a random salt suitable for PBKDF2.
    ///
    /// - Parameter length: Salt length in bytes (default: 16).
    /// - Returns: Random salt data.
    public static func generateSalt(length: Int = 16) -> Data {
        var salt = Data(count: length)
        salt.withUnsafeMutableBytes { ptr in
            guard let base = ptr.baseAddress else { return }
            _ = SecRandomCopyBytes(kSecRandomDefault, length, base)
        }
        return salt
    }
}
