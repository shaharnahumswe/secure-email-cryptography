# Project Summary

## Objective

Design and implement a secure email-exchange simulation that demonstrates
confidentiality, integrity, and authenticity without relying on high-level
cryptographic libraries.

## Architecture

The system integrates three independently implemented components:

1. **KASUMI-CBC** — symmetric encryption of the signed payload.
2. **ECDH on secp192r1** — agreement on a shared 128-bit session key.
3. **ElGamal signature over SHA-256** — verification that the decrypted email
   was not modified and was signed by the expected sender.

## Protocol sequence

1. Alice and Bob create ephemeral ECDH key pairs.
2. Both parties derive the same shared secret.
3. The x-coordinate is hashed with SHA-256 and truncated to 128 bits.
4. Alice signs the plaintext email.
5. Signature and plaintext are concatenated and encrypted with KASUMI-CBC.
6. Bob decrypts the packet and verifies the signature.

## Original evaluation

The academic report verified successful decryption and signature validation.
A one-bit modification test caused verification or decoding failure, showing
that modification of the transmitted packet is detectable by the receiving
workflow.

Approximate original timings on an Intel Core i7:

- ECDH: 0.0182 sec
- KASUMI encryption: 0.0007 sec
- total transaction: 0.0195 sec

## Educational scope

The project demonstrates cryptographic mechanics and protocol composition. It
is not intended to define a production protocol or replace audited security
libraries.
