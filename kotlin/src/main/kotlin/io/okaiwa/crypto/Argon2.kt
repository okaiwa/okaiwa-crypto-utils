// SPDX-License-Identifier: AGPL-3.0-only
//
// Argon2.kt — Argon2id key derivation via Bouncy Castle.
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

package io.okaiwa.crypto

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.security.SecureRandom

/**
 * Argon2id key derivation via Bouncy Castle.
 *
 * No custom cryptography — all operations delegate to Bouncy Castle's
 * Argon2 implementation.
 */
object Argon2 {

    /**
     * Argon2id parameters.
     *
     * These defaults exceed OWASP 2024 recommendations. Adjust based on
     * target device capabilities — mobile devices may need lower memory.
     *
     * @property memoryCostKiB Memory cost in kibibytes (KiB). Default: 65536 (64 MiB).
     * @property iterations Number of iterations (time cost). Default: 3.
     * @property parallelism Degree of parallelism. Default: 4.
     * @property outputLength Output key length in bytes. Default: 32.
     */
    data class Parameters(
        val memoryCostKiB: Int = 65536,   // 64 MiB
        val iterations: Int = 3,
        val parallelism: Int = 4,
        val outputLength: Int = 32
    ) {
        companion object {
            /** Default parameters suitable for server-side password hashing. */
            val DEFAULT = Parameters()

            /**
             * Mobile-optimized parameters (lower memory for constrained devices).
             * Still exceeds OWASP minimums.
             */
            val MOBILE = Parameters(
                memoryCostKiB = 32768,  // 32 MiB
                iterations = 3,
                parallelism = 2
            )
        }
    }

    /**
     * Derive a key from a password using Argon2id.
     *
     * @param password The password bytes (UTF-8 encoded).
     * @param salt A random salt (minimum 16 bytes recommended).
     * @param parameters Argon2id parameters (default: [Parameters.DEFAULT]).
     * @return The derived key bytes.
     * @throws CryptoUtilsException on failure.
     *
     * ## Security Notes
     *
     * - **Salt**: must be at least 16 bytes of cryptographically random data.
     *   Use [generateSalt] to generate.
     * - **Password**: should be UTF-8 encoded. Do not truncate.
     * - **Output**: suitable for use as an AES-256 key or HMAC key.
     */
    @JvmStatic
    @JvmOverloads
    fun deriveKey(
        password: ByteArray,
        salt: ByteArray,
        parameters: Parameters = Parameters.DEFAULT
    ): ByteArray {
        require(password.isNotEmpty()) { "password must not be empty" }
        require(salt.size >= 8) { "salt must be at least 8 bytes (16+ recommended)" }

        // Build Argon2id parameters.
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withSalt(salt)
            .withMemoryAsKB(parameters.memoryCostKiB)
            .withIterations(parameters.iterations)
            .withParallelism(parameters.parallelism)
            .build()

        // Generate the key.
        val generator = Argon2BytesGenerator()
        generator.init(params)

        val output = ByteArray(parameters.outputLength)
        generator.generateBytes(password, output)

        // Note: the caller is responsible for zeroizing the password ByteArray
        // after use. Argon2 does not defensively clear it here because the
        // caller may need it for subsequent operations (e.g. verification).

        return output
    }

    /**
     * Generate a random salt suitable for Argon2id.
     *
     * Uses [SecureRandom] which delegates to the platform's CSPRNG.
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
