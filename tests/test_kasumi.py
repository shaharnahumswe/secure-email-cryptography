import os

import pytest

from secure_email_crypto.kasumi import CBCMode, KasumiCipher, pad, unpad


def test_block_round_trip() -> None:
    cipher = KasumiCipher(bytes.fromhex("00112233445566778899AABBCCDDEEFF"))
    plaintext = bytes.fromhex("0123456789ABCDEF")
    assert cipher.decrypt_block(cipher.encrypt_block(plaintext)) == plaintext


def test_cbc_round_trip_for_multiple_lengths() -> None:
    key = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    iv = bytes.fromhex("0102030405060708")
    for plaintext in [b"a", b"eight888", b"a longer plaintext message"]:
        mode = CBCMode(KasumiCipher(key), iv)
        assert mode.decrypt(mode.encrypt(plaintext)) == plaintext


def test_unpad_rejects_corrupted_padding() -> None:
    with pytest.raises(ValueError):
        unpad(b"invalid\x02\x03")
