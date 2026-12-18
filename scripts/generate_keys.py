import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from services import crypto_service as crypto
base = os.path.dirname(os.path.dirname(__file__))
crypto.configure(os.path.join(base, 'keys'))
private, public = crypto.load_or_create_keys()
crypto.load_or_create_aes_key()
print('Generated/loaded ML-DSA-65 key pair and AES-256 key in keys/.')
print('Public key bytes:', len(public.public_bytes_raw()))
