// SPDX-License-Identifier: AGPL-3.0-only
//
// CryptoUtilsError.swift — Error types for Okaiwa Crypto Utils.

import Foundation

/// Errors thrown by CryptoUtils operations.
public enum CryptoUtilsError: Error, CustomStringConvertible {
    /// Argon2id key derivation failed.
    case argon2Failed(String)
    /// AES-256-GCM encryption failed.
    case encryptionFailed(String)
    /// AES-256-GCM decryption or authentication failed.
    case decryptionFailed(String)
    /// PBKDF2-SHA256 key derivation failed.
    case pbkdf2Failed(String)
    /// Shamir Secret Sharing operation failed.
    case shamirFailed(String)

    public var description: String {
        switch self {
        case .argon2Failed(let msg): return "Argon2 error: \(msg)"
        case .encryptionFailed(let msg): return "Encryption error: \(msg)"
        case .decryptionFailed(let msg): return "Decryption error: \(msg)"
        case .pbkdf2Failed(let msg): return "PBKDF2 error: \(msg)"
        case .shamirFailed(let msg): return "Shamir SSS error: \(msg)"
        }
    }
}
