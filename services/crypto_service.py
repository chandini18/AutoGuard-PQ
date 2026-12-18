import base64
import hashlib
import json
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
except ImportError as exc:
    MLDSA65PrivateKey = MLDSA65PublicKey = None
    MLDSA_IMPORT_ERROR = exc
else:
    MLDSA_IMPORT_ERROR = None

KEY_DIR = None
PRIVATE_FILE = 'mldsa65_private.bin'
PUBLIC_FILE = 'mldsa65_public.bin'
AES_FILE = 'aes256.key'

def configure(key_dir):
    global KEY_DIR
    KEY_DIR = key_dir
    os.makedirs(KEY_DIR, exist_ok=True)

def require_mldsa():
    if MLDSA65PrivateKey is None:
        raise RuntimeError(
            'ML-DSA support is unavailable. Install dependencies with: '
            'pip install -r requirements.txt. This project requires cryptography >= 48.'
        )

def load_or_create_keys():
    require_mldsa()
    priv_path = os.path.join(KEY_DIR, PRIVATE_FILE)
    pub_path = os.path.join(KEY_DIR, PUBLIC_FILE)
    if os.path.exists(priv_path) and os.path.exists(pub_path):
        private = MLDSA65PrivateKey.from_seed_bytes(open(priv_path, 'rb').read())
        public = MLDSA65PublicKey.from_public_bytes(open(pub_path, 'rb').read())
        return private, public
    private = MLDSA65PrivateKey.generate()
    public = private.public_key()
    open(priv_path, 'wb').write(private.private_bytes_raw())
    open(pub_path, 'wb').write(public.public_bytes_raw())
    return private, public

def load_or_create_aes_key():
    path = os.path.join(KEY_DIR, AES_FILE)
    if os.path.exists(path):
        return open(path, 'rb').read()
    key = AESGCM.generate_key(bit_length=256)
    open(path, 'wb').write(key)
    return key

def sha3_256(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()

def canonical_manifest(update_id, vehicle_id, version, timestamp, firmware_hash):
    payload = {
        'update_id': update_id,
        'vehicle_id': vehicle_id,
        'version': version,
        'timestamp': timestamp,
        'sha3_256': firmware_hash,
    }
    return json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()

def sign(manifest: bytes) -> bytes:
    private, _ = load_or_create_keys()
    return private.sign(manifest, b'AutoGuard-PQ-v1')

def verify(manifest: bytes, signature: bytes) -> bool:
    _, public = load_or_create_keys()
    try:
        public.verify(signature, manifest, b'AutoGuard-PQ-v1')
        return True
    except Exception:
        return False

def encrypt(plaintext: bytes):
    key = load_or_create_aes_key()
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return nonce, ciphertext

def decrypt(nonce: bytes, ciphertext: bytes):
    key = load_or_create_aes_key()
    return AESGCM(key).decrypt(nonce, ciphertext, None)

def b64(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii')

def unb64(data: str) -> bytes:
    return base64.b64decode(data.encode('ascii'))
