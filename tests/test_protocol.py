import pytest

from secure_email_crypto.ecc import ECDHAgent
from secure_email_crypto.protocol import SecureEmailPacket, SecureEmailProtocol


def test_protocol_round_trip() -> None:
    alice = ECDHAgent()
    bob = ECDHAgent()
    protocol = SecureEmailProtocol()
    key = protocol.establish_session_key(alice, bob)
    packet = protocol.create_packet("Hello Bob", key)
    received = protocol.receive_packet(packet, key, protocol.sender_signer.public_key)
    assert received.plaintext == "Hello Bob"
    assert received.signature_valid


def test_ciphertext_tampering_is_detected_or_rejected() -> None:
    alice = ECDHAgent()
    bob = ECDHAgent()
    protocol = SecureEmailProtocol()
    key = protocol.establish_session_key(alice, bob)
    packet = protocol.create_packet("Hello Bob", key)
    corrupted = bytearray(packet.ciphertext)
    corrupted[len(corrupted) // 2] ^= 1
    tampered = SecureEmailPacket(iv=packet.iv, ciphertext=bytes(corrupted))
    try:
        received = protocol.receive_packet(tampered, key, protocol.sender_signer.public_key)
    except (ValueError, UnicodeDecodeError):
        return
    assert not received.signature_valid
