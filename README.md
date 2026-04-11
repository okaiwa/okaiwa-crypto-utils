# Okaiwa Crypto Utils

**Argon2, AES-256-GCM, PBKDF2, Shamir Secret Sharing for iOS and Android**

Okaiwa Crypto Utils provides native cryptographic utility functions for the Okaiwa platform. Each module wraps proven, audited libraries — no custom cryptographic primitives.

## Capabilities

| Module                 | Swift Implementation  | Kotlin Implementation   |
|------------------------|-----------------------|-------------------------|
| **Argon2id**           | C libargon2 binding   | Bouncy Castle           |
| **AES-256-GCM**        | CryptoKit             | javax.crypto (AES/GCM)  |
| **PBKDF2-SHA256**      | CommonCrypto          | javax.crypto (PBKDF2)   |
| **Shamir SSS (GF(256))** | Pure Swift           | Pure Kotlin             |

## Security Properties

- **Argon2id**: memory-hard KDF resistant to GPU/ASIC attacks. Recommended by OWASP for password hashing. Parameters: 64 MiB memory, 3 iterations, 4 parallelism.
- **AES-256-GCM**: authenticated encryption (AEAD). Provides both confidentiality and integrity. 96-bit random nonce per encryption.
- **PBKDF2-SHA256**: 100,000 iterations for phone number hashing. Provides a computationally expensive one-way function.
- **Shamir Secret Sharing**: information-theoretically secure. Any `t-1` shares reveal zero information about the secret. Operates over GF(256) for byte-level splitting.

## Building

### Swift (iOS)

```bash
cd swift
swift build
swift test
```

### Kotlin (Android)

```bash
cd kotlin
./gradlew build
./gradlew test
```

## Usage

### Swift

```swift
import CryptoUtils

// Argon2id key derivation
let key = try Argon2.deriveKey(password: passwordData, salt: salt)

// AES-256-GCM encryption
let encrypted = try AES256GCM.encrypt(plaintext: data, key: key)
let decrypted = try AES256GCM.decrypt(encrypted: encrypted, key: key)

// PBKDF2 for phone hash
let hash = try PBKDF2.deriveKey(password: phoneData, salt: salt)

// Shamir Secret Sharing (2-of-3)
let shares = try ShamirSecretSharing.split(secret: keyData, threshold: 2, totalShares: 3)
let recovered = try ShamirSecretSharing.combine(shares: [shares[0], shares[2]])
```

### Kotlin

```kotlin
import io.okaiwa.crypto.*

// Argon2id key derivation
val key = Argon2.deriveKey(password, salt)

// AES-256-GCM encryption
val encrypted = AES256GCM.encrypt(plaintext, key)
val decrypted = AES256GCM.decrypt(encrypted, key)

// PBKDF2 for phone hash
val hash = PBKDF2.deriveKey(phoneBytes, salt)

// Shamir Secret Sharing (2-of-3)
val shares = ShamirSecretSharing.split(keyBytes, threshold = 2, totalShares = 3)
val recovered = ShamirSecretSharing.combine(listOf(shares[0], shares[2]))
```

## License

This project is licensed under the **GNU Affero General Public License v3.0** — see [LICENSE](LICENSE) for details.

Copyright 2026 Globodai FZCO. All rights reserved.
