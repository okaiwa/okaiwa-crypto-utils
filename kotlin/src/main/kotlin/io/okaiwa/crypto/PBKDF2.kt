// SPDX-License-Identifier: AGPL-3.0-only
//
// PBKDF2.kt — PBKDF2-HMAC-SHA256 key derivation via javax.crypto.
//
// PBKDF2 applies HMAC-SHA256 iteratively to derive a key from a password
// and salt. 100,000 iterations make brute-force expensive.
//
// Security properties:
// - Iteration count (100,000) per OWASP 2024 recommendation for SHA-256.
// - Salt prevents precomputation attacks (rainbow tables).
// - HMAC-SHA256 provides 256-bit security.
//
// Primary use case: deriving a hash from phone numbers for contact
// discovery without exposing the raw phone number.
//
// For password hashing, prefer Argon2id (memory-hard). PBKDF2 is used
// here for phone number hashing where Argon2's memory requirements
// would be prohibitive for batch operations.

package io.okaiwa.crypto

import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/**
 * PBKDF2-HMAC-SHA256 key derivation via javax.crypto.
 *
 * No custom cryptography — all operations delegate to the JCA
 * [SecretKeyFactory] with the "PBKDF2WithHmacSHA256" algorithm.
 */
object PBKDF2 {

    /**
     * Default iteration count.
     *
     * 100,000 iterations per OWASP 2024 recommendations for PBKDF2-SHA256.
     * This makes each derivation take ~100ms on modern hardware.
     */
    const val DEFAULT_ITERATIONS = 100_000

    /**
     * Derive a key using PBKDF2-HMAC-SHA256.
     *
     * @param password The input data (e.g. UTF-8 encoded phone number).
     * @param salt A random salt (minimum 16 bytes recommended).
     * @param iterations Number of HMAC iterations (default: 100,000).
     * @param keyLengthBytes Output key length in bytes (default: 32).
     * @return The derived key bytes.
     * @throws CryptoUtilsException on failure.
     *
     * ## Security Notes
     *
     * - **Salt**: must be at least 16 bytes of cryptographically random data.
     * - **Iterations**: 100,000 is the OWASP minimum for SHA-256.
     * - **Output**: suitable as an AES key, HMAC key, or opaque hash.
     */
    @JvmStatic
    @JvmOverloads
    fun deriveKey(
        password: ByteArray,
        salt: ByteArray,
        iterations: Int = DEFAULT_ITERATIONS,
        keyLengthBytes: Int = 32
    ): ByteArray {
        require(password.isNotEmpty()) { "password must not be empty" }
        require(salt.size >= 8) { "salt must be at least 8 bytes (16+ recommended)" }
        require(keyLengthBytes in 1..64) { "key length must be 1-64 bytes" }

        // Convert password bytes to char array for PBEKeySpec.
        // PBEKeySpec requires chars. We decode the bytes as UTF-8 to produce
        // the correct character representation, matching the behavior of
        // CommonCrypto's CCKeyDerivationPBKDF which accepts raw bytes.
        // Note: PBKDF2 spec (RFC 2898) operates on byte strings. Java's
        // PBEKeySpec re-encodes chars as UTF-8 internally (PKCS#5 v2.1),
        // so we must decode from UTF-8 first to avoid double-encoding.
        val passwordChars = String(password, Charsets.UTF_8).toCharArray()

        try {
            val keySpec = PBEKeySpec(
                passwordChars,
                salt,
                iterations,
                keyLengthBytes * 8  // PBEKeySpec takes bits, not bytes
            )

            val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            val key = factory.generateSecret(keySpec)

            // Clear the password chars from memory.
            keySpec.clearPassword()

            return key.encoded
        } finally {
            // Zeroize the password char array.
            passwordChars.fill('\u0000')
        }
    }

    /**
     * Hash a phone number for privacy-preserving contact discovery.
     *
     * Produces a deterministic hash that can be compared server-side
     * without exposing the raw phone number.
     *
     * @param phoneNumber The E.164 formatted phone number (e.g. "+14155550100").
     * @param salt Server-provided salt for the hashing operation.
     * @return 32-byte hash of the phone number.
     * @throws CryptoUtilsException on failure.
     *
     * ## Privacy Notes
     *
     * - The phone number space is small (~10^10 for US numbers), so the
     *   hash alone is NOT sufficient. The server must implement rate
     *   limiting and access controls.
     * - The salt should be kept secret on the server side.
     */
    @JvmStatic
    fun hashPhoneNumber(
        phoneNumber: String,
        salt: ByteArray
    ): ByteArray {
        val phoneBytes = phoneNumber.toByteArray(Charsets.UTF_8)
        return deriveKey(phoneBytes, salt)
    }

    /**
     * Generate a random salt suitable for PBKDF2.
     *
     * @param length Salt length in bytes (default: 16).
     * @return Random salt bytes.
     */
    @JvmStatic
    @JvmOverloads
    fun generateSalt(length: Int = 16): ByteArray {
        val salt = ByteArray(length)
        SecureRandom().nextBytes(salt)
        return salt
    }
}
