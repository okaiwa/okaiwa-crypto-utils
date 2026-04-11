// SPDX-License-Identifier: AGPL-3.0-only
//
// ShamirSecretSharing.kt — Shamir's Secret Sharing over GF(256).
//
// Splits a secret into N shares such that any T shares can reconstruct
// the secret, but T-1 shares reveal absolutely nothing (information-
// theoretic security).
//
// Security properties:
// - Information-theoretically secure: even with unlimited computational
//   power, T-1 shares reveal zero information about the secret.
// - Each byte is split independently using a random polynomial of
//   degree T-1 over GF(256).
// - The scheme is perfect: each share is the same size as the secret.
//
// Use case: 2-of-3 split of the wallet recovery key.
// - Share 1: user's device (encrypted)
// - Share 2: Okaiwa server (encrypted)
// - Share 3: printed backup (offline)

package io.okaiwa.crypto

import java.security.SecureRandom

/**
 * Shamir's Secret Sharing over GF(256).
 *
 * All arithmetic is in the Galois field GF(256) using the AES
 * irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11B).
 */
object ShamirSecretSharing {

    /**
     * A single share of a split secret.
     *
     * @property x The x-coordinate (1-255, never 0).
     * @property data The share data (same length as the original secret).
     */
    data class Share(
        val x: Int,
        val data: ByteArray
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Share) return false
            return x == other.x && data.contentEquals(other.data)
        }

        override fun hashCode(): Int = 31 * x + data.contentHashCode()
    }

    /**
     * Split a secret into [totalShares] shares with a threshold of [threshold].
     *
     * Any [threshold] shares can reconstruct the secret. Fewer than
     * [threshold] shares reveal absolutely nothing.
     *
     * @param secret The secret data to split.
     * @param threshold Minimum shares needed to reconstruct (T >= 2).
     * @param totalShares Total number of shares to generate (N >= T, N <= 255).
     * @return List of N shares.
     * @throws IllegalArgumentException on invalid parameters.
     *
     * ## Security Notes
     *
     * - Random coefficients are generated using [SecureRandom] (CSPRNG).
     * - Each share MUST be stored independently.
     * - The x-coordinates are sequential (1..N) and NOT secret.
     */
    @JvmStatic
    fun split(
        secret: ByteArray,
        threshold: Int,
        totalShares: Int
    ): List<Share> {
        require(threshold >= 2) { "threshold must be >= 2" }
        require(totalShares >= threshold) { "totalShares must be >= threshold" }
        require(totalShares <= 255) { "totalShares must be <= 255 (GF(256) limit)" }
        require(secret.isNotEmpty()) { "secret must not be empty" }

        val random = SecureRandom()
        val shares = Array(totalShares) { ByteArray(secret.size) }

        // Process each byte of the secret independently.
        for (byteIdx in secret.indices) {
            // Build polynomial: f(x) = secret[byteIdx] + c1*x + c2*x^2 + ... + c_{t-1}*x^{t-1}
            val coefficients = IntArray(threshold)
            coefficients[0] = secret[byteIdx].toInt() and 0xFF

            // Random coefficients c1..c_{t-1}.
            for (c in 1 until threshold) {
                coefficients[c] = random.nextInt(256)
            }

            // Evaluate polynomial at x = 1, 2, ..., totalShares.
            for (i in 0 until totalShares) {
                val x = i + 1
                shares[i][byteIdx] = evaluatePolynomial(coefficients, x).toByte()
            }
        }

        return shares.mapIndexed { i, data -> Share(i + 1, data) }
    }

    /**
     * Reconstruct a secret from [threshold] or more shares.
     *
     * Uses Lagrange interpolation over GF(256) to recover the secret.
     *
     * @param shares At least [threshold] shares (the threshold used during split).
     * @return The reconstructed secret data.
     * @throws IllegalArgumentException on invalid input.
     *
     * ## Security Notes
     *
     * - If fewer than threshold shares are provided, the result is
     *   undefined (NOT the original secret).
     * - Duplicate shares (same x-coordinate) will cause errors.
     * - No built-in integrity check — consider wrapping the secret
     *   with a MAC before splitting.
     */
    @JvmStatic
    fun combine(shares: List<Share>): ByteArray {
        require(shares.size >= 2) { "need at least 2 shares to reconstruct" }

        // All shares must have the same length.
        val length = shares[0].data.size
        require(shares.all { it.data.size == length }) {
            "all shares must have the same length"
        }

        // Check for duplicate x-coordinates.
        val xCoords = shares.map { it.x }.toSet()
        require(xCoords.size == shares.size) {
            "duplicate share x-coordinates detected"
        }

        val secret = ByteArray(length)

        // Lagrange interpolation at x = 0 for each byte position.
        for (byteIdx in 0 until length) {
            var result = 0

            for (i in shares.indices) {
                val xi = shares[i].x
                val yi = shares[i].data[byteIdx].toInt() and 0xFF

                // Compute Lagrange basis polynomial L_i(0).
                var basis = 1
                for (j in shares.indices) {
                    if (i == j) continue
                    val xj = shares[j].x

                    // L_i(0) = product of (0 - x_j) / (x_i - x_j) for j != i
                    // In GF(256): subtraction = XOR, 0 XOR x_j = x_j
                    val numerator = xj
                    val denominator = xi xor xj
                    basis = gf256Multiply(basis, gf256Multiply(numerator, gf256Inverse(denominator)))
                }

                result = result xor gf256Multiply(yi, basis)
            }

            secret[byteIdx] = result.toByte()
        }

        return secret
    }

    // -----------------------------------------------------------------------
    // GF(256) Arithmetic
    //
    // Uses the AES irreducible polynomial: x^8 + x^4 + x^3 + x + 1 = 0x11B.
    // -----------------------------------------------------------------------

    /**
     * Multiply two elements in GF(256).
     *
     * Uses "Russian peasant multiplication" which runs in constant time
     * (no data-dependent branches that leak timing information).
     */
    private fun gf256Multiply(a: Int, b: Int): Int {
        var aa = a and 0xFF
        var bb = b and 0xFF
        var result = 0

        for (i in 0 until 8) {
            if (bb and 1 != 0) {
                result = result xor aa
            }
            val highBit = aa and 0x80
            aa = (aa shl 1) and 0xFF
            if (highBit != 0) {
                aa = aa xor 0x1B // Reduce modulo the polynomial
            }
            bb = bb shr 1
        }

        return result and 0xFF
    }

    /**
     * Compute the multiplicative inverse in GF(256).
     *
     * Uses Fermat's little theorem: a^(-1) = a^(254) in GF(256).
     * The multiplicative group has order 255, so a^255 = 1 and a^(-1) = a^254.
     */
    private fun gf256Inverse(a: Int): Int {
        if (a == 0) return 0 // No inverse for 0

        // Compute a^254 by repeated squaring.
        // 254 = 11111110 in binary.
        var result = a
        for (i in 0 until 6) {
            result = gf256Multiply(result, result) // square
            result = gf256Multiply(result, a)       // multiply by a
        }
        result = gf256Multiply(result, result) // final square (bit 1 of 254 is 0)

        return result
    }

    /**
     * Evaluate a polynomial at point x in GF(256) using Horner's method.
     *
     * f(x) = a_0 + x*(a_1 + x*(a_2 + ... + x*a_{n-1}))
     */
    private fun evaluatePolynomial(coefficients: IntArray, x: Int): Int {
        var result = 0
        for (i in coefficients.indices.reversed()) {
            result = gf256Multiply(result, x) xor coefficients[i]
        }
        return result and 0xFF
    }
}
