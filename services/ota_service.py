import os
import uuid
from datetime import datetime, timezone
from . import crypto_service as crypto


def utc_now():
    return datetime.now(timezone.utc)


def parse_version(v):
    try:
        return tuple(int(x) for x in v.split('.'))
    except Exception:
        raise ValueError('Version must use numeric semantic format, e.g. 2.0.0')


def create_update(db, base_dir, vehicle_id, version, release_notes, filename, plaintext):
    parse_version(version)
    update_id = 'UPD-' + uuid.uuid4().hex[:10].upper()
    timestamp = int(utc_now().timestamp())
    digest = crypto.sha3_256(plaintext)
    manifest = crypto.canonical_manifest(update_id, vehicle_id, version, timestamp, digest)
    signature = crypto.sign(manifest)
    nonce, encrypted = crypto.encrypt(plaintext)

    package_name = update_id + '.pkg'
    package_path = os.path.join(base_dir, 'storage', 'packages', package_name)
    with open(package_path, 'wb') as f:
        f.write(encrypted)

    db.execute('''INSERT INTO updates
        (update_id,vehicle_id,filename,version,release_notes,created_at,timestamp,sha3_256,
         signature_b64,nonce_b64,package_path,status)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?)''',
        (update_id, vehicle_id, filename, version, release_notes, utc_now().isoformat(), timestamp,
         digest, crypto.b64(signature), crypto.b64(nonce), package_path, 'PUBLISHED'))
    db.commit()
    return update_id


def verify_and_install(
    db, update_row, vehicle_row, actor='vehicle-simulator',
    ciphertext_override=None
):
    checks = []
    def check(name, passed, reason=''):
        checks.append({'name': name, 'passed': bool(passed), 'reason': reason})
        return passed

    current_version = vehicle_row['current_version']
    try:
        version_ok = parse_version(update_row['version']) > parse_version(current_version)
    except Exception:
        version_ok = False
    check('Firmware version', version_ok, f"incoming={update_row['version']}, current={current_version}")

    now = int(utc_now().timestamp())
    timestamp_ok = abs(now - update_row['timestamp']) <= 86400
    check('Timestamp', timestamp_ok, 'Update timestamp is within the 24-hour demo window')

    manifest = crypto.canonical_manifest(update_row['update_id'], update_row['vehicle_id'], update_row['version'], update_row['timestamp'], update_row['sha3_256'])
    signature_ok = crypto.verify(manifest, crypto.unb64(update_row['signature_b64']))
    check('ML-DSA-65 signature', signature_ok, 'Manufacturer signature verification')

    replay = db.execute('''SELECT 1 FROM audit_logs WHERE update_id=? AND event_type='INSTALL_SUCCESS' LIMIT 1''', (update_row['update_id'],)).fetchone()
    replay_ok = replay is None
    check('Replay detection', replay_ok, 'Update ID has not previously been installed')

    try:
        if ciphertext_override is None:
            with open(update_row['package_path'], 'rb') as f:
                ciphertext = f.read()
        else:
            ciphertext = ciphertext_override
        plaintext = crypto.decrypt(crypto.unb64(update_row['nonce_b64']), ciphertext)
        decrypt_ok = True
    except Exception as exc:
        plaintext = b''
        decrypt_ok = False
        decrypt_error = str(exc)
    check('AES-256-GCM decryption', decrypt_ok, 'Authenticated decryption' if decrypt_ok else decrypt_error)

    actual_hash = crypto.sha3_256(plaintext) if decrypt_ok else ''
    hash_ok = decrypt_ok and actual_hash == update_row['sha3_256']
    check('SHA3-256 integrity', hash_ok, f"expected={update_row['sha3_256']}, actual={actual_hash}")

    passed = all(c['passed'] for c in checks)
    if passed:
        db.execute('UPDATE vehicles SET current_version=?, last_update=?, status=? WHERE vehicle_id=?',
                   (update_row['version'], utc_now().isoformat(), 'UPDATED', update_row['vehicle_id']))
        db.execute('UPDATE updates SET status=? WHERE update_id=?', ('INSTALLED', update_row['update_id']))
        db.execute('''INSERT INTO audit_logs(timestamp,actor,vehicle_id,update_id,event_type,status,message)
                      VALUES(?,?,?,?,?,?,?)''',
                   (utc_now().isoformat(), actor, update_row['vehicle_id'], update_row['update_id'],
                    'INSTALL_SUCCESS', 'SUCCESS', 'All security checks passed; firmware installed.'))
        db.commit()
    else:
        failed = ', '.join(c['name'] for c in checks if not c['passed'])

        # Mark the rejected package so it immediately disappears
        # from the Vehicle Simulator available OTA updates.
        db.execute(
            'UPDATE updates SET status=? WHERE update_id=?',
            ('REJECTED', update_row['update_id'])
        )

        db.execute('''INSERT INTO audit_logs(timestamp,actor,vehicle_id,update_id,event_type,status,message)
                      VALUES(?,?,?,?,?,?,?)''',
                   (utc_now().isoformat(), actor, update_row['vehicle_id'], update_row['update_id'],
                    'VERIFY_FAILED', 'REJECTED', f'Update rejected. Failed checks: {failed}'))
        db.commit()

    return passed, checks
