from secure_email_crypto import ECDHAgent, SecureEmailProtocol

alice = ECDHAgent()
bob = ECDHAgent()
protocol = SecureEmailProtocol()

key = protocol.establish_session_key(alice, bob)
packet = protocol.create_packet("Confidential message", key)
received = protocol.receive_packet(packet, key, protocol.sender_signer.public_key)

print(received.plaintext)
print("Signature valid:", received.signature_valid)
