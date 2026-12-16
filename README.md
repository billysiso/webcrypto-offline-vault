# webcrypto-offline-vault

A **new standalone FOSS demonstration released in December 2026**. It is not a representation of earlier SisoLabs product history and is not part of any private product repository.

Zero-dependency ES module for browser and Node.js environments using the Web Crypto API:
- PBKDF2 with SHA-256 and 600,000 iterations to derive an AES-256 key.
- AES-256-GCM authenticated encryption with a fresh 96-bit nonce.
- Canonical JSON encoding and SHA-256 integrity digests for backup payloads.

## Requirements

Node.js 20+ or a modern browser with `crypto.subtle` and `TextEncoder`.

## Example

```js
import { encrypt, decrypt, backupDigest, verifyBackupDigest } from './src/index.js';

const encrypted = await encrypt({ notes: ['offline'] }, 'correct horse battery staple');
const restored = await decrypt(encrypted, 'correct horse battery staple');

const digest = await backupDigest(restored);
console.log(await verifyBackupDigest(restored, digest)); // true
```

## Security notes

This is an educational starter, not a professionally audited password manager or a guarantee of secure key storage. Password strength matters. The salt and nonce are public metadata; never reuse a nonce with the same AES-GCM key. The digest detects accidental or malicious modification only when the expected digest is trusted separately; an unkeyed digest does not authenticate its own source. Do not store passwords in source code or commit real user data.

The canonicalization function supports JSON-compatible values only and rejects cycles, non-finite numbers, and unsupported object values.

## Tests

`npm test` (Node's built-in test runner; no dependencies).
