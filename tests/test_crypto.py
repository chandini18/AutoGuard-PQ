import os, tempfile
from services import crypto_service as c

def test_sha3():
    assert len(c.sha3_256(b'hello')) == 64

def test_aes_roundtrip(tmp_path):
    c.configure(str(tmp_path))
    nonce, ct = c.encrypt(b'firmware')
    assert c.decrypt(nonce, ct) == b'firmware'

def test_mldsa_roundtrip(tmp_path):
    c.configure(str(tmp_path))
    private, public = c.load_or_create_keys()
    message = b'update manifest'
    sig = private.sign(message, b'AutoGuard-PQ-v1')
    public.verify(sig, message, b'AutoGuard-PQ-v1')
