# Secure Email Exchange — Cryptography From Scratch

[![Tests](https://github.com/shaharnahumswe-stack/secure-email-cryptography/actions/workflows/tests.yml/badge.svg)](https://github.com/shaharnahumswe-stack/secure-email-cryptography/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Security](https://img.shields.io/badge/Purpose-Educational-orange)

An educational hybrid-cryptography project that simulates a secure email
exchange between Alice and Bob. The system combines:

- **KASUMI in CBC mode** for message confidentiality
- **ECDH on secp192r1** for shared-session-key establishment
- **SHA-256 + ElGamal signatures** for integrity and sender authentication

The cryptographic primitives are implemented directly in Python rather than
through high-level cryptography libraries, with the goal of demonstrating
low-level algorithmic understanding.

> **Important:** This repository is an academic demonstration, not a
> production-ready security library. Modern applications should use audited,
> authenticated-encryption libraries and current recommended parameters.

<p align="center">
  <img src="assets/architecture.svg" alt="Secure email cryptographic flow" width="950">
</p>

## Security goals

The protocol demonstrates three core properties:

| Goal | Mechanism |
|---|---|
| Confidentiality | KASUMI block cipher in CBC mode |
| Integrity | SHA-256 hash protected by the sender's signature |
| Authenticity | ElGamal signature verification with the sender's public key |
| Session-key agreement | ECDH over secp192r1 |

## End-to-end flow

1. Alice and Bob generate ephemeral ECDH key pairs.
2. They exchange public keys and independently derive the same 128-bit session key.
3. Alice hashes and signs the plaintext email using ElGamal.
4. The signature and plaintext are serialized into one payload.
5. A random IV is generated and the payload is encrypted using KASUMI-CBC.
6. Bob decrypts the packet and verifies the signature against Alice's public key.
7. A modified message fails signature verification or payload validation.

## Repository structure

```text
.
├── .github/workflows/       # Continuous-integration test workflow
├── assets/                  # Architecture diagram
├── docs/                    # Project summary and original implementation
├── examples/                # Example usage
├── src/secure_email_crypto/ # Modular Python package
├── tests/                   # Automated tests for every protocol layer
├── pyproject.toml
├── requirements.txt
└── SECURITY.md
```

## Quick start

Clone the repository:

```bash
git clone https://github.com/shaharnahumswe-stack/secure-email-cryptography.git
cd secure-email-cryptography
```

Create and activate a virtual environment:

```bash
python -m venv .venv
```

```bash
# Windows
.venv\Scripts\activate

# macOS / Linux
source .venv/bin/activate
```

Install the package and development dependencies:

```bash
pip install -e ".[dev]"
```

Run the demonstration:

```bash
secure-email-demo --message "Confidential project update"
```

Run the automated tests:

```bash
pytest -q
```

## Python example

```python
from secure_email_crypto import ECDHAgent, SecureEmailProtocol

alice = ECDHAgent()
bob = ECDHAgent()
protocol = SecureEmailProtocol()

session_key = protocol.establish_session_key(alice, bob)
packet = protocol.create_packet("Hello Bob", session_key)
received = protocol.receive_packet(
    packet,
    session_key,
    protocol.sender_signer.public_key,
)

print(received.plaintext)
print(received.signature_valid)
```

## Implementation highlights

### KASUMI and CBC

The block-cipher implementation includes the S7 and S9 substitution tables,
FI/FO/FL round functions, a 128-bit key schedule, an eight-round Feistel
network, CBC chaining, and block padding validation.

### ECDH

The elliptic-curve module implements point validation, point addition,
doubling, and scalar multiplication. Both participants derive a shared point
on secp192r1, hash its x-coordinate with SHA-256, and use the first 16 bytes as
the KASUMI session key.

### ElGamal signatures

The sender signs a SHA-256 digest with a fresh random value `k` that is
invertible modulo `p - 1`. The receiver verifies the signature using the
sender's public key.

## Testing and validation

The test suite covers:

- KASUMI block encryption/decryption round trips
- CBC round trips across different message lengths
- corrupted-padding rejection
- ECDH shared-key equality
- invalid elliptic-curve public-key rejection
- signature verification and tampering detection
- complete protocol round trip
- ciphertext-tampering detection or rejection

GitHub Actions runs the suite automatically on Python 3.10, 3.11, and 3.12.

## Academic results

The accompanying report measured the original implementation on an Intel Core
i7 and recorded approximate timings of:

- ECDH key exchange: **0.0182 seconds**
- KASUMI encryption: **0.0007 seconds**
- complete transaction: **0.0195 seconds**

These figures are environment-dependent and are presented only as academic
observations.

## Limitations and production considerations

This project intentionally favors transparency and educational value over
production security. In a real system, the following should be changed:

- use a modern audited AEAD construction such as AES-GCM or ChaCha20-Poly1305
- use contemporary recommended curves and mature cryptographic libraries
- use a standards-based KDF rather than direct hash truncation
- use production-strength signature parameters or modern signature schemes
- authenticate protocol metadata and protect against replay attacks
- manage keys with secure storage, rotation, revocation, and certificate validation

See [`SECURITY.md`](SECURITY.md) for the complete scope statement.

## Authors

- Shahar Nahum
- Arad Harush
