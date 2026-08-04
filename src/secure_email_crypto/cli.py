"""Command-line demo for the hybrid secure-email protocol."""

from __future__ import annotations

import argparse
import time

from .ecc import ECDHAgent
from .protocol import SecureEmailProtocol


def build_email(body: str) -> str:
    timestamp = time.ctime()
    return (
        f"Date: {timestamp}\n"
        "From: alice@university.edu\n"
        "To: bob@university.edu\n"
        "Subject: Confidential Project Update\n\n"
        f"{body}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Educational secure-email exchange demo")
    parser.add_argument(
        "--message",
        default="Project grades attached. Please review ASAP.",
        help="Email body to sign and encrypt",
    )
    arguments = parser.parse_args()

    print("=== Secure Email Exchange Simulation ===")
    print("Architecture: KASUMI-CBC | ECDH secp192r1 | ElGamal signature\n")

    alice = ECDHAgent()
    bob = ECDHAgent()
    protocol = SecureEmailProtocol()

    started = time.perf_counter()
    session_key = protocol.establish_session_key(alice, bob)
    key_exchange_time = time.perf_counter() - started

    email = build_email(arguments.message)
    started = time.perf_counter()
    packet = protocol.create_packet(email, session_key)
    encryption_time = time.perf_counter() - started

    started = time.perf_counter()
    received = protocol.receive_packet(packet, session_key, protocol.sender_signer.public_key)
    decryption_time = time.perf_counter() - started

    print(f"Session key established: {session_key.hex().upper()}")
    print(f"IV: {packet.iv.hex().upper()}")
    print(f"Ciphertext bytes: {len(packet.ciphertext)}")
    print(f"Signature valid: {received.signature_valid}")
    print("\nReceived email:\n")
    print(received.plaintext)
    print("\nPerformance")
    print(f"ECDH:       {key_exchange_time:.6f} sec")
    print(f"Encryption: {encryption_time:.6f} sec")
    print(f"Decryption: {decryption_time:.6f} sec")


if __name__ == "__main__":
    main()
