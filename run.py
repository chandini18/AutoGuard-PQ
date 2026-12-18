import argparse
import os
import ssl
from app import create_app

parser = argparse.ArgumentParser()
parser.add_argument('--tls', action='store_true', help='Run with TLS 1.3 using certs/tls.crt and certs/tls.key')
args = parser.parse_args()

app = create_app()
app.config['TLS_ENABLED'] = args.tls

if __name__ == '__main__':
    if args.tls:
        cert = os.path.join('keys', 'tls.crt')
        key = os.path.join('keys', 'tls.key')
        if not (os.path.exists(cert) and os.path.exists(key)):
            raise SystemExit('TLS certificates not found. Run: python scripts/generate_tls_cert.py')
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(cert, key)
        app.run(host='127.0.0.1', port=5443, ssl_context=context, debug=True)
    else:
        app.run(host='127.0.0.1', port=5000, debug=True)
