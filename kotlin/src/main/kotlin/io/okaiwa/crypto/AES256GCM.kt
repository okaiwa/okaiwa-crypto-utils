// SPDX-License-Identifier: AGPL-3.0-only
//
// AES256GCM.kt — AES-256-GCM authenticated encryption via javax.crypto.
//
// AES-256-GCM provides authenticated encryption with associated data (AEAD):
// - Confidentiality: AES-256 in counter mode encrypts the plaintext.
// - Integrity: GCM produces a 128-bit authentication tag that detects any
//   modification of the ciphertext or associated data.
//
// Security properties:
// - 256-bit key: provides 128-bit security against quantum adversaries.
// - 96-bit random nonce: collision probability is negligible for up to
//   2^32 messages under the same key. Rotate key for higher volumes.
// - MUST NOT reuse a (key, nonce) pair. Each encryption generates a fresh
//   random nonce via SecureRandom.

package io.okaiwa.crypto

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * AES-256-GCM authenticated encryption via javax.crypto.
 *
 * No custom cryptography — all operations delegate to the JCA/JCE
 * provider (BouncyCastle on Android, or the platform default).
 */
object AES256GCM {

    /** GCM nonce size in bytes (96 bits, per NIST SP 800-38D recommendation). */
    private const val NONCE_SIZE = 12

    /** GCM authentication tag size in bits (128 bits, maximum security). */
    private const val TAG_SIZE_BITS = 128

    /** GCM authentication tag size in bytes. */
    private const val TAG_SIZE_BYTES = TAG_SIZE_BITS / 8

    /**
     * The output of an AES-256-GCM encryption operation.
     *
     * @property nonce 96-bit nonce (12 bytes), randomly generated.
     * @property ciphertext The encrypted data (same length as plaintext).
     * @property tag 128-bit GCM authentication tag (16 bytes).
     */
    data class EncryptedData(
        val nonce: ByteArray,
        val ciphertext: ByteArray,
        val tag: ByteArray
    ) {
        /**
         * Serialize to a single contiguous buffer: `nonce || ciphertext || tag`.
         *
         * Total size = 12 + plaintext.size + 16 bytes.
         */
        fun toCombined(): ByteArray {
            // javax.crypto returns ciphertext + tag concatenated.
            return nonce + ciphertext + tag
        }

        companion object {
            /**
             * Deserialize from the combined format: `nonce (12) || ciphertext (N) || tag (16)`.
             *
             * @param data The combined encrypted data.
             * @throws CryptoUtilsException if the data is too short.
             */
            fun fromCombined(data: ByteArray): EncryptedData {
                require(data.size >= NONCE_SIZE + TAG_SIZE_BYTES) {
                    "Encrypted data too short: expected >= ${NONCE_SIZE + TAG_SIZE_BYTES} bytes, got ${data.size}"
                }
                val nonce = data.copyOfRange(0, NONCE_SIZE)
                val tag = data.copyOfRange(data.size - TAG_SIZE_BYTES, data.size)
                val ciphertext = data.copyOfRange(NONCE_SIZE, data.size - TAG_SIZE_BYTES)
                return EncryptedData(nonce, ciphertext, tag)
            }
        }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is EncryptedData) return false
            return nonce.contentEquals(other.nonce) &&
                    ciphertext.contentEquals(other.ciphertext) &&
                    tag.contentEquals(other.tag)
        }

        override fun hashCode(): Int {
            var result = nonce.contentHashCode()
            result = 31 * result + ciphertext.contentHashCode()
            result = 31 * result + tag.contentHashCode()
            return result
        }
    }

    /**
     * Encrypt plaintext with AES-256-GCM.
     *
     * A fresh 96-bit random nonce is generated using [SecureRandom].
     *
     * @param plaintext The data to encrypt.
     * @param key A 256-bit (32-byte) symmetric key.
     * @param associatedData Optional additional authenticated data (AAD).
     *        Not encrypted, but authenticated by the GCM tag.
     * @return The encrypted data (nonce + ciphertext + tag).
     * @throws CryptoUtilsException on failure.
     *
     * ## Security Notes
     *
     * - The key MUST be 32 bytes. Use Argon2id or HKDF to derive.
     * - NEVER reuse a (key, nonce) pair. This function generates a random
     *   nonce each time.
     */
    @JvmStatic
    @JvmOverloads
    fun encrypt(
        plaintext: ByteArray,
        key: ByteArray,
        associatedData: ByteArray? = null
    ): EncryptedData {
        require(key.size == 32) { "AES-256-GCM requires a 32-byte key, got ${key.size}" }

        // Generate a fresh random nonce (96 bits).
        val nonce = ByteArray(NONCE_SIZE)
        SecureRandom().nextBytes(nonce)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val keySpec = SecretKeySpec(key, "AES")
        val gcmSpec = GCMParameterSpec(TAG_SIZE_BITS, nonce)

        cipher.init(Cipher.ENCRYPT_MODE, keySpec, gcmSpec)
        if (associatedData != null) {
            cipher.updateAAD(associatedData)
        }

        // javax.crypto GCM returns ciphertext || tag concatenated.
        val ciphertextAndTag = cipher.doFinal(plaintext)

        // Split into ciphertext and tag.
        val ciphertext = ciphertextAndTag.copyOfRange(0, ciphertextAndTag.size - TAG_SIZE_BYTES)
        val tag = ciphertextAndTag.copyOfRange(ciphertextAndTag.size - TAG_SIZE_BYTES, ciphertextAndTag.size)

        return EncryptedData(nonce, ciphertext, tag)
    }

    /**
     * Decrypt AES-256-GCM ciphertext.
     *
     * Verifies the authentication tag before returning the plaintext.
     * If verification fails, an [javax.crypto.AEADBadTagException] is thrown.
     *
     * @param encrypted The encrypted data.
     * @param key The 256-bit symmetric key used for encryption.
     * @param associatedData The same AAD used during encryption (if any).
     * @return The decrypted plaintext.
     * @throws javax.crypto.AEADBadTagException if authentication fails.
     *
     * ## Security Notes
     *
     * - Authentication failure means the data was tampered with or the key is wrong.
     * - Do NOT retry with different parameters.
     */
    @JvmStatic
    @JvmOverloads
    fun decrypt(
        encrypted: EncryptedData,
        key: ByteArray,
        associatedData: ByteArray? = null
    ): ByteArray {
        require(key.size == 32) { "AES-256-GCM requires a 32-byte key, got ${key.size}" }

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val keySpec = SecretKeySpec(key, "AES")
        val gcmSpec = GCMParameterSpec(TAG_SIZE_BITS, encrypted.nonce)

        cipher.init(Cipher.DECRYPT_MODE, keySpec, gcmSpec)
        if (associatedData != null) {
            cipher.updateAAD(associatedData)
        }

        // javax.crypto expects ciphertext || tag concatenated for decryption.
        val ciphertextAndTag = encrypted.ciphertext + encrypted.tag
        return cipher.doFinal(ciphertextAndTag)
    }

    /**
     * Encrypt and return the combined format (nonce || ciphertext || tag).
     */
    @JvmStatic
    @JvmOverloads
    fun encryptCombined(
        plaintext: ByteArray,
        key: ByteArray,
        associatedData: ByteArray? = null
    ): ByteArray {
        return encrypt(plaintext, key, associatedData).toCombined()
    }

    /**
     * Decrypt from the combined format (nonce || ciphertext || tag).
     */
    @JvmStatic
    @JvmOverloads
    fun decryptCombined(
        data: ByteArray,
        key: ByteArray,
        associatedData: ByteArray? = null
    ): ByteArray {
        return decrypt(EncryptedData.fromCombined(data), key, associatedData)
    }
}
