import os, subprocess, shutil
base = os.path.dirname(os.path.dirname(__file__))
keys = os.path.join(base, 'keys')
os.makedirs(keys, exist_ok=True)
if not shutil.which('openssl'):
    raise SystemExit('OpenSSL was not found on PATH. Install OpenSSL first.')
cert = os.path.join(keys, 'tls.crt')
key = os.path.join(keys, 'tls.key')
cmd = ['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','365','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,IP:127.0.0.1']
subprocess.run(cmd, check=True)
print('Generated:', cert)
print('Generated:', key)
print('The Flask development server will use these for HTTPS; Python/OpenSSL negotiates TLS 1.3 when supported.')
