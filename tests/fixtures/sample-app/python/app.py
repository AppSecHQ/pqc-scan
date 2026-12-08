import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


def make_keys():
    signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    exchange_key = ec.generate_private_key(ec.SECP256R1())
    return signing_key, exchange_key


def agree(private_key, peer_public_key):
    return private_key.exchange(ec.ECDH(), peer_public_key)


def sign(private_key, message):
    return private_key.sign(message, padding.PKCS1v15(), hashes.SHA256())


def legacy_checksum(data):
    return hashlib.md5(data).hexdigest()
