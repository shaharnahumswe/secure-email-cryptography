# Security Policy and Scope

## Educational-use notice

This repository implements cryptographic primitives from scratch for academic
study. It has not undergone professional cryptographic review and must not be
used to protect real secrets, credentials, customer data, or production
communications.

## Known limitations

- KASUMI-CBC does not provide built-in authenticated encryption.
- The ElGamal demonstration uses compact classroom parameters.
- secp192r1 is included to match the original assignment, not as a current
  production recommendation.
- The session key is derived by hashing and truncating a curve coordinate,
  rather than using a standards-based KDF with contextual binding.
- The simulation does not include certificates, replay protection, key
  revocation, secure persistence, or endpoint compromise handling.

## Production recommendation

Use a maintained cryptographic library and a reviewed protocol built around
modern AEAD, key derivation, signature, identity, and key-management
standards. Do not design custom cryptographic protocols for production use.
