# TLS 1.3 implementation notes

This version configures the Flask server to allow TLS 1.3 only when started with `--tls`. The vehicle installation route downloads the published encrypted package from the authenticated `/ota/package/<update_id>` endpoint over HTTPS, validates the server certificate using `keys/tls.crt`, and passes the downloaded ciphertext into the existing verification workflow.

## Setup on macOS

1. Open Terminal and `cd` into this project folder.
2. Create/activate a virtual environment if needed: `python3 -m venv .venv` then `source .venv/bin/activate`.
3. Install dependencies: `python -m pip install -r requirements.txt`.
4. Generate the ML-DSA/AES keys: `python scripts/generate_keys.py`.
5. Generate the local TLS certificate: `python scripts/generate_tls_cert.py`.
6. Initialize the database if needed: `python scripts/init_db.py`.
7. Start TLS mode: `python run.py --tls`.
8. Open `https://127.0.0.1:5443` and sign in. The local self-signed certificate may show a browser warning; the Python vehicle download verifies the certificate against `keys/tls.crt`.

## Verify TLS 1.3

In another Terminal window, from the project folder, run:

```bash
openssl s_client -connect 127.0.0.1:5443 -tls1_3 -CAfile keys/tls.crt
```

Confirm the negotiated protocol is TLSv1.3. This implementation is a local software demonstration, not a deployed vehicle-to-server network. Do not expose Flask's development server to the public internet.
