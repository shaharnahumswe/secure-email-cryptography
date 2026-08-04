from secure_email_crypto.signature import ElGamalSignature


def test_signature_verification_and_tampering() -> None:
    signer = ElGamalSignature()
    message = b"confidential email"
    signature = signer.sign(message)
    assert signer.verify(message, signature, signer.public_key)
    assert not signer.verify(b"tampered email", signature, signer.public_key)
