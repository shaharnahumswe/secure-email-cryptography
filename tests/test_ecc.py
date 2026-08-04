import pytest

from secure_email_crypto.ecc import ECDHAgent, SECP192R1


def test_ecdh_participants_derive_same_key() -> None:
    alice = ECDHAgent()
    bob = ECDHAgent()
    assert alice.derive_session_key(bob.public_key) == bob.derive_session_key(alice.public_key)


def test_rejects_point_outside_curve() -> None:
    alice = ECDHAgent()
    with pytest.raises(ValueError):
        alice.derive_session_key((1, 1))


def test_generator_is_on_curve() -> None:
    assert SECP192R1.contains(SECP192R1.generator)
