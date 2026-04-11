// SPDX-License-Identifier: AGPL-3.0-only
//
// AES256GCM.swift — AES-256-GCM authenticated encryption via CryptoKit.
//
// AES-256-GCM provides authenticated encryption with associated data (AEAD):
// - Confidentiality: AES-256 in counter mode (CTR) encrypts the plaintext.
// - Integrity: GCM produces a 128-bit authentication tag that detects any
//   modification of the ciphertext or associated data.
// - Authentication: the tag also authenticates the sender (anyone who
//   knows the key).
//
// Security properties:
// - 256-bit key: provides 128-bit security against quantum adversaries
//   (Grover's algorithm).
// - 96-bit random nonce: probability of collision is negligible for up to
//   2^32 messages under the same key. For higher volumes, rotate the key.
// - MUST NOT reuse a (key, nonce) pair. Each encryption generates a fresh
//   random nonce via the OS CSPRNG.

import CryptoKit
import Foundation

/// AES-256-GCM authenticated encryption via Apple CryptoKit.
///
/// No custom cryptography — all operations delegate to CryptoKit's
/// hardware-accelerated AES-GCM implementation.
public enum AES256GCM {

    /// The output of an AES-256-GCM encryption operation.
    ///
    /// Contains the nonce, ciphertext, and authentication tag.
    /// The combined representation is: `nonce (12) || ciphertext (N) || tag (16)`.
    public struct EncryptedData: Sendable {
        /// 96-bit nonce (12 bytes), randomly generated per encryption.
        public let nonce: Data
        /// The encrypted ciphertext (same length as plaintext).
        public let ciphertext: Data
        /// 128-bit GCM authentication tag (16 bytes).
        public let tag: Data

        /// Serialize to a single contiguous buffer: `nonce || ciphertext || tag`.
        ///
        /// Total size = 12 + plaintext.count + 16 = plaintext.count + 28 bytes.
        public var combined: Data {
            var data = Data(capacity: nonce.count + ciphertext.count + tag.count)
            data.append(nonce)
            data.append(ciphertext)
            data.append(tag)
            return data
        }

        /// Deserialize from the combined format: `nonce (12) || ciphertext (N) || tag (16)`.
        ///
        /// - Parameter data: The combined encrypted data.
        /// - Throws: `CryptoUtilsError.decryptionFailed` if the data is too short.
        public init(combined data: Data) throws {
            // Minimum size: 12 (nonce) + 0 (empty plaintext) + 16 (tag) = 28
            guard data.count >= 28 else {
                throw CryptoUtilsError.decryptionFailed(
                    "encrypted data too short: expected >= 28 bytes, got \(data.count)"
                )
            }
            self.nonce = data.prefix(12)
            self.tag = data.suffix(16)
            self.ciphertext = data.dropFirst(12).dropLast(16)
        }

        internal init(nonce: Data, ciphertext: Data, tag: Data) {
            self.nonce = nonce
            self.ciphertext = ciphertext
            self.tag = tag
        }
    }

    /// Encrypt plaintext with AES-256-GCM.
    ///
    /// A fresh 96-bit random nonce is generated for each call using the
    /// OS CSPRNG. The nonce is included in the output and does not need
    /// to be stored separately.
    ///
    /// - Parameters:
    ///   - plaintext: The data to encrypt.
    ///   - key: A 256-bit (32-byte) symmetric key.
    ///   - associatedData: Optional additional authenticated data (AAD).
    ///     Not encrypted, but authenticated by the GCM tag.
    /// - Returns: The encrypted data (nonce + ciphertext + tag).
    /// - Throws: `CryptoUtilsError.encryptionFailed` on failure.
    ///
    /// ## Security Notes
    ///
    /// - The key MUST be 32 bytes (256 bits). Use Argon2id or HKDF to derive.
    /// - NEVER reuse a (key, nonce) pair. This function generates a random
    ///   nonce each time, making reuse astronomically unlikely.
    /// - The authentication tag covers both the ciphertext and any
    ///   associated data, preventing tampering.
    public static func encrypt(
        plaintext: Data,
        key: Data,
        associatedData: Data? = nil
    ) throws -> EncryptedData {
        guard key.count == 32 else {
            throw CryptoUtilsError.encryptionFailed(
                "AES-256-GCM requires a 32-byte key, got \(key.count) bytes"
            )
        }

        let symmetricKey = SymmetricKey(data: key)

        // Generate a fresh random nonce (96 bits / 12 bytes).
        // CryptoKit generates this internally when no nonce is specified,
        // but we do it explicitly for clarity.
        let nonce = AES.GCM.Nonce()

        let sealedBox: AES.GCM.SealedBox
        if let aad = associatedData {
            sealedBox = try AES.GCM.seal(
                plaintext,
                using: symmetricKey,
                nonce: nonce,
                authenticating: aad
            )
        } else {
            sealedBox = try AES.GCM.seal(
                plaintext,
                using: symmetricKey,
                nonce: nonce
            )
        }

        return EncryptedData(
            nonce: Data(sealedBox.nonce),
            ciphertext: Data(sealedBox.ciphertext),
            tag: Data(sealedBox.tag)
        )
    }

    /// Decrypt AES-256-GCM ciphertext.
    ///
    /// Verifies the authentication tag before returning the plaintext.
    /// If the tag verification fails (tampered ciphertext, wrong key,
    /// wrong nonce, or wrong associated data), an error is thrown.
    ///
    /// - Parameters:
    ///   - encrypted: The encrypted data (nonce + ciphertext + tag).
    ///   - key: The 256-bit symmetric key used for encryption.
    ///   - associatedData: The same AAD used during encryption (if any).
    /// - Returns: The decrypted plaintext.
    /// - Throws: `CryptoUtilsError.decryptionFailed` if authentication fails.
    ///
    /// ## Security Notes
    ///
    /// - Authentication failure means the ciphertext was tampered with,
    ///   the key is wrong, or the associated data doesn't match.
    /// - Do NOT retry with different parameters — this is not a "wrong
    ///   password" situation. The data has been corrupted or attacked.
    public static func decrypt(
        encrypted: EncryptedData,
        key: Data,
        associatedData: Data? = nil
    ) throws -> Data {
        guard key.count == 32 else {
            throw CryptoUtilsError.decryptionFailed(
                "AES-256-GCM requires a 32-byte key, got \(key.count) bytes"
            )
        }

        let symmetricKey = SymmetricKey(data: key)

        let nonce = try AES.GCM.Nonce(data: encrypted.nonce)
        let sealedBox = try AES.GCM.SealedBox(
            nonce: nonce,
            ciphertext: encrypted.ciphertext,
            tag: encrypted.tag
        )

        let plaintext: Data
        if let aad = associatedData {
            plaintext = try AES.GCM.open(sealedBox, using: symmetricKey, authenticating: aad)
        } else {
            plaintext = try AES.GCM.open(sealedBox, using: symmetricKey)
        }

        return plaintext
    }

    /// Encrypt plaintext and return the combined format (nonce || ciphertext || tag).
    ///
    /// Convenience method that returns a single `Data` blob.
    public static func encryptCombined(
        plaintext: Data,
        key: Data,
        associatedData: Data? = nil
    ) throws -> Data {
        let encrypted = try encrypt(plaintext: plaintext, key: key, associatedData: associatedData)
        return encrypted.combined
    }

    /// Decrypt from the combined format (nonce || ciphertext || tag).
    ///
    /// Convenience method that accepts a single `Data` blob.
    public static func decryptCombined(
        data: Data,
        key: Data,
        associatedData: Data? = nil
    ) throws -> Data {
        let encrypted = try EncryptedData(combined: data)
        return try decrypt(encrypted: encrypted, key: key, associatedData: associatedData)
    }
}
