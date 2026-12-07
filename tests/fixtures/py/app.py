from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding, x25519, ed25519
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
ct = key.public_key().encrypt(b"x", padding.OAEP(mgf=None, algorithm=None, label=None))
ec_key = ec.generate_private_key(ec.SECP256R1())
shared = ec_key.exchange(ec.ECDH(), ec_key.public_key())
xk = x25519.X25519PrivateKey.generate()
sk = ed25519.Ed25519PrivateKey.generate()
token = jwt.encode(payload, key, algorithm="RS256")
# RSA is mentioned in this comment but is not a call.
