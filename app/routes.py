import os
import requests
from functools import wraps
from flask import render_template, request, redirect, url_for, session, flash, jsonify, current_app, send_file
from werkzeug.utils import secure_filename
from werkzeug.security import check_password_hash
from .db import get_db
from services import crypto_service as crypto
from services.ota_service import create_update, verify_and_install, utc_now


def register_routes(app):
    crypto.configure(app.config['KEY_DIR'])

    def login_required(role=None):
        def decorator(fn):
            @wraps(fn)
            def wrapper(*args, **kwargs):
                if 'username' not in session:
                    return redirect(url_for('login'))
                if role and session.get('role') != role:
                    flash('Access denied.', 'danger')
                    return redirect(url_for('dashboard'))
                return fn(*args, **kwargs)
            return wrapper
        return decorator

    @app.route('/')
    def index():
        if 'username' in session:
            return redirect(url_for('dashboard'))
        return redirect(url_for('login'))

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if request.method == 'POST':
            db = get_db()
            user = db.execute('SELECT * FROM users WHERE username=?', (request.form['username'],)).fetchone()
            if user and check_password_hash(user['password_hash'], request.form['password']):
                session.clear()
                session['username'] = user['username']
                session['role'] = user['role']
                return redirect(url_for('dashboard'))
            flash('Invalid username or password.', 'danger')
        return render_template('login.html')

    @app.route('/logout')
    def logout():
        session.clear()
        return redirect(url_for('login'))

    @app.route('/dashboard')
    @login_required()
    def dashboard():
        db = get_db()
        stats = {
            'vehicles': db.execute('SELECT COUNT(*) c FROM vehicles').fetchone()['c'],
            'updates': db.execute('SELECT COUNT(*) c FROM updates').fetchone()['c'],
            'successful': db.execute("SELECT COUNT(*) c FROM audit_logs WHERE event_type='INSTALL_SUCCESS'").fetchone()['c'],
            'security': db.execute("SELECT COUNT(*) c FROM audit_logs WHERE status='REJECTED'").fetchone()['c'],
        }
        vehicles = db.execute('SELECT * FROM vehicles ORDER BY vehicle_id').fetchall()
        updates = db.execute('SELECT * FROM updates ORDER BY id DESC LIMIT 10').fetchall()
        logs = db.execute("""
        SELECT * FROM audit_logs
        WHERE event_type NOT IN (
            'ATTACK_PACKAGE_SENT',
            'TAMPER_SIMULATION',
            'SIGNATURE_ATTACK',
            'REPLAY_SIMULATION'
        )
        ORDER BY id DESC
        LIMIT 10
    """).fetchall()
        return render_template('dashboard.html', stats=stats, vehicles=vehicles, updates=updates, logs=logs)

    @app.route('/manufacturer', methods=['GET', 'POST'])
    @login_required('manufacturer')
    def manufacturer():
        db = get_db()
        vehicles = db.execute('SELECT * FROM vehicles ORDER BY vehicle_id').fetchall()
        if request.method == 'POST':
            file = request.files.get('firmware')
            vehicle_id = request.form['vehicle_id']
            version = request.form['version'].strip()
            notes = request.form.get('release_notes', '').strip()
            if not file or not file.filename:
                flash('Choose a firmware file.', 'danger')
                return redirect(url_for('manufacturer'))
            safe_name = secure_filename(file.filename)
            data = file.read()
            if len(data) == 0:
                flash('Firmware file is empty.', 'danger')
                return redirect(url_for('manufacturer'))
            upload_path = os.path.join(current_app.config['UPLOAD_DIR'], safe_name)
            with open(upload_path, 'wb') as f:
                f.write(data)
            try:
                update_id = create_update(db, current_app.config['BASE_DIR'], vehicle_id, version, notes, safe_name, data)
                db.execute('''INSERT INTO audit_logs(timestamp,actor,vehicle_id,update_id,event_type,status,message)
                              VALUES(?,?,?,?,?,?,?)''',
                           (utc_now().isoformat(), session['username'], vehicle_id, update_id, 'UPLOAD', 'SUCCESS', 'Firmware secured and published.'))
                db.commit()
                flash(f'Update {update_id} published with SHA3-256 + ML-DSA-65 + AES-256-GCM.', 'success')
            except Exception as exc:
                flash(f'Could not secure update: {exc}', 'danger')
        return render_template('manufacturer.html', vehicles=vehicles)

    @app.route('/vehicle')
    @login_required()
    def vehicle():
        db = get_db()
        vehicles = db.execute('SELECT * FROM vehicles').fetchall()
        updates = db.execute("SELECT * FROM updates WHERE status='PUBLISHED' ORDER BY id DESC").fetchall()
        return render_template('vehicle.html', vehicles=vehicles, updates=updates)

    @app.get('/ota/package/<update_id>')
    @login_required()
    def ota_package_download(update_id):
        # This endpoint is intended to be called over HTTPS in TLS mode.
        db = get_db()
        update = db.execute(
            'SELECT * FROM updates WHERE update_id=?', (update_id,)
        ).fetchone()
        if not update or update['status'] != 'PUBLISHED':
            return jsonify({'error': 'Update not available'}), 404
        package_path = update['package_path']
        if not os.path.isfile(package_path):
            return jsonify({'error': 'Package file missing'}), 404
        return send_file(
            package_path,
            as_attachment=True,
            download_name=f'{update_id}.pkg',
            mimetype='application/octet-stream'
        )

    @app.post('/vehicle/install/<update_id>')
    @login_required()
    def vehicle_install(update_id):
        db = get_db()
        update = db.execute('SELECT * FROM updates WHERE update_id=?', (update_id,)).fetchone()
        vehicle = db.execute('SELECT * FROM vehicles WHERE vehicle_id=?', (update['vehicle_id'],)).fetchone() if update else None
        if not update or not vehicle:
            flash('Update or vehicle not found.', 'danger')
            return redirect(url_for('vehicle'))

        # The simulator must retrieve the package through the TLS 1.3 endpoint,
        # rather than reading the package directly from the filesystem.
        if not current_app.config.get('TLS_ENABLED', False):
            flash('Start the app with TLS 1.3 enabled: python run.py --tls', 'danger')
            return redirect(url_for('vehicle'))

        cert_path = os.path.join(current_app.config['KEY_DIR'], 'tls.crt')
        download_url = f'https://127.0.0.1:5443/ota/package/{update_id}'
        try:
            response = requests.get(
                download_url,
                cookies=dict(request.cookies),
                verify=cert_path,
                timeout=30,
                allow_redirects=False
            )
            response.raise_for_status()
            passed, checks = verify_and_install(
                db, update, vehicle, ciphertext_override=response.content
            )
        except requests.RequestException as exc:
            flash(f'HTTPS package download failed: {exc}', 'danger')
            return redirect(url_for('vehicle'))

        if passed:
            flash(f'{update_id} installed successfully after HTTPS download and security checks.', 'success')
        else:
            failed = ', '.join(x['name'] for x in checks if not x['passed'])
            flash(f'{update_id} rejected. Failed: {failed}', 'danger')
        return redirect(url_for('vehicle'))

    @app.route('/admin/logs')
    @login_required('admin')
    def admin_logs():
        db = get_db()
        logs = db.execute('SELECT * FROM audit_logs ORDER BY id DESC').fetchall()
        return render_template('logs.html', logs=logs)

    @app.route('/attacker/upload', methods=['POST'])
    @login_required('admin')
    def attacker_upload():
        db = get_db()

        file = request.files.get('firmware')
        vehicle_id = request.form.get('vehicle_id', '').strip()
        version = request.form.get('version', '').strip()

        if not file or not file.filename:
            flash('Choose a firmware file to send.', 'danger')
            return redirect(url_for('attacker'))

        if not vehicle_id or not version:
            flash('Vehicle ID and firmware version are required.', 'danger')
            return redirect(url_for('attacker'))

        safe_name = secure_filename(file.filename)
        data = file.read()

        if not data:
            flash('The firmware file is empty.', 'danger')
            return redirect(url_for('attacker'))

        upload_path = os.path.join(
            current_app.config['UPLOAD_DIR'],
            'attacker_' + safe_name
        )

        with open(upload_path, 'wb') as f:
            f.write(data)

        try:
            # Create an intercepted OTA package so the attacker
            # can modify the package before vehicle verification.
            update_id = create_update(
                db,
                current_app.config['BASE_DIR'],
                vehicle_id,
                version,
                'Firmware package intercepted and sent by attacker.',
                safe_name,
                data
            )

            # Apply the selected attack immediately. This is important because
            # an untouched attacker upload is a validly signed/encrypted update
            # and could otherwise be installed by the vehicle simulator.
            attack_type = request.form.get('attack_type', '').strip().lower()

            if attack_type == 'tamper':
                with open(package_path := db.execute(
                    'SELECT package_path FROM updates WHERE update_id=?', (update_id,)
                ).fetchone()['package_path'], 'rb') as f:
                    package_data = bytearray(f.read())
                if package_data:
                    package_data[len(package_data) // 2] ^= 0xFF
                with open(package_path, 'wb') as f:
                    f.write(package_data)
                event_type = 'TAMPER_SIMULATION'
                attack_message = 'Encrypted package modified by attacker; AES-GCM integrity should reject it.'

            elif attack_type == 'signature':
                row = db.execute(
                    'SELECT signature_b64 FROM updates WHERE update_id=?', (update_id,)
                ).fetchone()
                bad_signature = bytearray(crypto.unb64(row['signature_b64']))
                bad_signature[0] ^= 0x01
                db.execute(
                    'UPDATE updates SET signature_b64=? WHERE update_id=?',
                    (crypto.b64(bytes(bad_signature)), update_id)
                )
                event_type = 'SIGNATURE_ATTACK'
                attack_message = 'ML-DSA signature modified by attacker; signature verification should reject it.'

            elif attack_type == 'replay':
                db.execute(
                    'UPDATE updates SET version=? WHERE update_id=?',
                    ('0.9.0', update_id)
                )
                event_type = 'REPLAY_SIMULATION'
                attack_message = 'Older firmware version simulated for rollback/replay detection.'

            else:
                db.execute('UPDATE updates SET status=? WHERE update_id=?', ('REJECTED', update_id))
                db.commit()
                flash('Select a valid attack type.', 'danger')
                return redirect(url_for('attacker'))

            db.execute(
                '''INSERT INTO audit_logs
                (timestamp,actor,vehicle_id,update_id,event_type,status,message)
                VALUES(?,?,?,?,?,?,?)''',
                (
                    utc_now().isoformat(),
                    session['username'],
                    vehicle_id,
                    update_id,
                    event_type,
                    'ATTACK',
                    attack_message
                )
            )
            db.commit()

            flash(
                f'Attack package {update_id} prepared. The vehicle must reject it during verification.',
                'warning'
            )

        except Exception as exc:
            flash(f'Could not send attack package: {exc}', 'danger')

        return redirect(url_for('attacker'))

    @app.post('/attack/tamper/<update_id>')
    @login_required('admin')
    def attack_tamper(update_id):
        db = get_db(); row = db.execute('SELECT * FROM updates WHERE update_id=?', (update_id,)).fetchone()
        if not row: return jsonify({'error': 'not found'}), 404
        with open(row['package_path'], 'rb') as f: data = bytearray(f.read())
        if data: data[len(data)//2] ^= 0xFF
        with open(row['package_path'], 'wb') as f: f.write(data)
        db.execute('''INSERT INTO audit_logs(timestamp,actor,vehicle_id,update_id,event_type,status,message)
                      VALUES(?,?,?,?,?,?,?)''',
                   (utc_now().isoformat(), session['username'], row['vehicle_id'], update_id, 'TAMPER_SIMULATION', 'ATTACK', 'Encrypted package byte modified for demo.'))
        db.commit()
        flash('Tampering simulated. The next installation should fail AES-GCM/hash verification.', 'warning')
        return redirect(url_for('attacker'))

    @app.post('/attack/signature/<update_id>')
    @login_required('admin')
    def attack_signature(update_id):
        db = get_db(); row = db.execute('SELECT * FROM updates WHERE update_id=?', (update_id,)).fetchone()
        if not row: return jsonify({'error': 'not found'}), 404
        bad = bytearray(crypto.unb64(row['signature_b64']))
        bad[0] ^= 0x01
        db.execute('UPDATE updates SET signature_b64=? WHERE update_id=?', (crypto.b64(bytes(bad)), update_id))
        db.execute('''INSERT INTO audit_logs(timestamp,actor,vehicle_id,update_id,event_type,status,message)
                      VALUES(?,?,?,?,?,?,?)''',
                   (utc_now().isoformat(), session['username'], row['vehicle_id'], update_id, 'SIGNATURE_ATTACK', 'ATTACK', 'Signature modified for demo.'))
        db.commit()
        flash('Invalid signature simulated.', 'warning')
        return redirect(url_for('attacker'))

    @app.post('/attack/replay/<update_id>')
    @login_required('admin')
    def attack_replay(update_id):
        db = get_db(); row = db.execute('SELECT * FROM updates WHERE update_id=?', (update_id,)).fetchone()
        if not row: return jsonify({'error': 'not found'}), 404
        # Force the selected update to look older than the current vehicle firmware.
        db.execute('UPDATE updates SET version=? WHERE update_id=?', ('0.9.0', update_id))
        db.execute('''INSERT INTO audit_logs(timestamp,actor,vehicle_id,update_id,event_type,status,message)
                      VALUES(?,?,?,?,?,?,?)''',
                   (utc_now().isoformat(), session['username'], row['vehicle_id'], update_id, 'REPLAY_SIMULATION', 'ATTACK', 'Old firmware version simulated for rollback/replay demo.'))
        db.commit()
        flash('Replay/rollback condition simulated by lowering the update version to 0.9.0.', 'warning')
        return redirect(url_for('attacker'))

    @app.route('/attacker')
    @login_required('admin')
    def attacker():
        db = get_db()

        vehicles = db.execute(
            'SELECT * FROM vehicles ORDER BY vehicle_id'
        ).fetchall()

        return render_template(
            'attacker.html',
            vehicles=vehicles
        )

    @app.route('/api/stats')
    @login_required()
    def api_stats():
        db = get_db()
        return jsonify({
            'vehicles': db.execute('SELECT COUNT(*) c FROM vehicles').fetchone()['c'],
            'updates': db.execute('SELECT COUNT(*) c FROM updates').fetchone()['c'],
            'successful': db.execute("SELECT COUNT(*) c FROM audit_logs WHERE event_type='INSTALL_SUCCESS'").fetchone()['c'],
            'rejected': db.execute("SELECT COUNT(*) c FROM audit_logs WHERE status='REJECTED'").fetchone()['c'],
        })
