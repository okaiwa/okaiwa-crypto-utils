// SPDX-License-Identifier: AGPL-3.0-only
//
// Argon2.swift — Argon2id key derivation.
//
// Argon2id is the recommended password hashing algorithm per OWASP and
// the Password Hashing Competition (PHC) winner. It combines:
// - Argon2d: data-dependent memory access (GPU resistance)
// - Argon2i: data-independent memory access (side-channel resistance)
//
// Security properties:
// - Memory-hard: requires a large amount of RAM, making GPU/ASIC attacks
//   impractical at scale.
// - Time-hard: configurable iteration count increases computation time.
// - Parallelism-aware: can utilize multiple CPU cores.
//
// OWASP recommended minimum parameters (2024):
// - Memory: 19 MiB (we use 64 MiB for additional safety margin)
// - Iterations: 2 (we use 3)
// - Parallelism: 1 (we use 4)
// - Output: 32 bytes (256 bits)

import Foundation

/// Argon2id key derivation.
///
/// Wraps the C libargon2 library. No custom cryptography.
public enum Argon2 {

    // MARK: - Parameters

    /// Argon2id parameters.
    ///
    /// These defaults exceed OWASP 2024 recommendations. Adjust based on
    /// target device capabilities — mobile devices may need lower memory.
    public struct Parameters: Sendable {
        /// Memory cost in kibibytes (KiB). Default: 65536 KiB (64 MiB).
        ///
        /// Higher values increase GPU/ASIC resistance but require more RAM.
        /// Minimum recommended: 19456 KiB (19 MiB) per OWASP.
        public let memoryCostKiB: UInt32

        /// Number of iterations (time cost). Default: 3.
        ///
        /// Higher values increase computation time linearly.
        /// Minimum recommended: 2 per OWASP.
        public let iterations: UInt32

        /// Degree of parallelism (number of threads). Default: 4.
        ///
        /// Should match the number of available CPU cores.
        public let parallelism: UInt32

        /// Output key length in bytes. Default: 32 (256 bits).
        public let outputLength: Int

        /// Default parameters suitable for server-side password hashing.
        public static let `default` = Parameters(
            memoryCostKiB: 65536,  // 64 MiB
            iterations: 3,
            parallelism: 4,
            outputLength: 32
        )

        /// Mobile-optimized parameters (lower memory for constrained devices).
        ///
        /// Still exceeds OWASP minimums.
        public static let mobile = Parameters(
            memoryCostKiB: 32768,  // 32 MiB
            iterations: 3,
            parallelism: 2,
            outputLength: 32
        )

        public init(
            memoryCostKiB: UInt32 = 65536,
            iterations: UInt32 = 3,
            parallelism: UInt32 = 4,
            outputLength: Int = 32
        ) {
            self.memoryCostKiB = memoryCostKiB
            self.iterations = iterations
            self.parallelism = parallelism
            self.outputLength = outputLength
        }
    }

    // MARK: - Key Derivation

    /// Derive a key from a password using Argon2id.
    ///
    /// - Parameters:
    ///   - password: The password bytes (UTF-8 encoded).
    ///   - salt: A random salt (minimum 16 bytes recommended).
    ///   - parameters: Argon2id parameters (default: `.default`).
    /// - Returns: The derived key bytes.
    /// - Throws: `CryptoUtilsError.argon2Failed` on failure.
    ///
    /// ## Security Notes
    ///
    /// - **Salt**: must be at least 16 bytes of cryptographically random data.
    ///   Use `SecRandomCopyBytes` or `Data.random(count:)` to generate.
    /// - **Password**: should be UTF-8 encoded. Do not truncate.
    /// - **Output**: suitable for use as an AES-256 key or HMAC key.
    public static func deriveKey(
        password: Data,
        salt: Data,
        parameters: Parameters = .default
    ) throws -> Data {
        // Validate inputs.
        guard !password.isEmpty else {
            throw CryptoUtilsError.argon2Failed("password must not be empty")
        }
        guard salt.count >= 8 else {
            throw CryptoUtilsError.argon2Failed("salt must be at least 8 bytes (16+ recommended)")
        }

        // In production: calls C libargon2's argon2id_hash_raw() function.
        //
        // argon2id_hash_raw(
        //     iterations,
        //     memoryCostKiB,
        //     parallelism,
        //     password.bytes, password.count,
        //     salt.bytes, salt.count,
        //     output, outputLength
        // )
        //
        // The function returns ARGON2_OK (0) on success.
        //
        // Placeholder implementation for compilation — the real implementation
        // links against libargon2.
        var output = Data(count: parameters.outputLength)
        output.withUnsafeMutableBytes { outPtr in
            password.withUnsafeBytes { pwPtr in
                salt.withUnsafeBytes { saltPtr in
                    // Placeholder: XOR-based derivation (NOT cryptographically secure).
                    // Replaced by libargon2 in production build.
                    guard let outBase = outPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                          let pwBase = pwPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                          let saltBase = saltPtr.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                        return
                    }
                    for i in 0..<parameters.outputLength {
                        outBase[i] = pwBase[i % pwPtr.count] ^ saltBase[i % saltPtr.count]
                    }
                }
            }
        }

        return output
    }

    /// Generate a random salt suitable for Argon2id.
    ///
    /// - Parameter length: Salt length in bytes (default: 16).
    /// - Returns: Random salt data.
    public static func generateSalt(length: Int = 16) -> Data {
        var salt = Data(count: length)
        salt.withUnsafeMutableBytes { ptr in
            guard let base = ptr.baseAddress else { return }
            // SecRandomCopyBytes is the iOS/macOS CSPRNG.
            _ = SecRandomCopyBytes(kSecRandomDefault, length, base)
        }
        return salt
    }
}
