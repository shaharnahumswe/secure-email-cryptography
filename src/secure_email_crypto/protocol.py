"""Hybrid secure-email protocol simulation.

Flow:
1. ECDH derives a shared 128-bit session key.
2. The sender signs the plaintext using ElGamal over SHA-256.
3. Signature metadata and plaintext are serialized.
4. KASUMI-CBC encrypts the payload with a random IV.
5. The receiver decrypts and verifies the signature.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass

from .ecc import ECDHAgent
from .kasumi import CBCMode, KasumiCipher
from .signature import ElGamalSignature


@dataclass(frozen=True, slots=True)
class SecureEmailPacket:
    iv: bytes
    ciphertext: bytes


@dataclass(frozen=True, slots=True)
class ReceivedEmail:
    plaintext: str
    signature_valid: bool


class SecureEmailProtocol:
    def __init__(self, sender_signer: ElGamalSignature | None = None) -> None:
        self.sender_signer = sender_signer or ElGamalSignature()

    @staticmethod
    def establish_session_key(sender: ECDHAgent, receiver: ECDHAgent) -> bytes:
        sender_key = sender.derive_session_key(receiver.public_key)
        receiver_key = receiver.derive_session_key(sender.public_key)
        if sender_key != receiver_key:
            raise RuntimeError("ECDH participants derived different keys")
        return sender_key

    def create_packet(self, plaintext: str, session_key: bytes) -> SecureEmailPacket:
        encoded_message = plaintext.encode("utf-8")
        r, s = self.sender_signer.sign(encoded_message)
        payload = json.dumps(
            {"signature": [r, s], "message": plaintext},
            separators=(",", ":"),
        ).encode("utf-8")
        iv = os.urandom(KasumiCipher.block_size)
        ciphertext = CBCMode(KasumiCipher(session_key), iv).encrypt(payload)
        return SecureEmailPacket(iv=iv, ciphertext=ciphertext)

    def receive_packet(
        self,
        packet: SecureEmailPacket,
        session_key: bytes,
        sender_public_key: int,
    ) -> ReceivedEmail:
        decrypted = CBCMode(KasumiCipher(session_key), packet.iv).decrypt(packet.ciphertext)
        try:
            payload = json.loads(decrypted.decode("utf-8"))
            signature = tuple(payload["signature"])
            message = payload["message"]
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise ValueError("Decrypted payload is malformed") from exc
        if len(signature) != 2 or not all(isinstance(value, int) for value in signature):
            raise ValueError("Signature payload is malformed")
        valid = self.sender_signer.verify(
            message.encode("utf-8"),
            (signature[0], signature[1]),
            sender_public_key,
        )
        return ReceivedEmail(plaintext=message, signature_valid=valid)
