# AutoGuard-PQ

A working academic prototype of the **AutoGuard-PQ: Post-Quantum Secure Over-the-Air Software Update Framework for Connected Vehicles** described in Review-1.

## What this prototype implements

- Manufacturer firmware upload
- SHA3-256 firmware integrity hash
- ML-DSA-65 digital signatures (FIPS 204) using `cryptography >= 47`
- AES-256-GCM authenticated encryption
- HTTPS/TLS 1.3 development server
- SQLite OTA/update/vehicle/audit database
- Simulated connected vehicle
- Firmware version validation
- Timestamp validation
- Replay/rollback detection
- Secure audit logging
- Admin dashboard
- Attack demonstrations: tampered package, invalid signature, replay/rollback

> This is a software simulation, not a real ECU/vehicle controller. It follows the scope of the Review-1 document.

## 1. Requirements

- Python 3.11+ recommended
- OpenSSL command-line tool for the optional TLS certificate

## 2. Setup

```bash
cd AutoGuard-PQ
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python scripts/generate_keys.py
python scripts/init_db.py
```

Windows activation:

```powershell
.venv\Scripts\activate
```

## 3. Run

HTTP development mode:

```bash
python run.py
```

Then open `http://127.0.0.1:5000`.

TLS 1.3 mode:

```bash
python scripts/generate_tls_cert.py
python run.py --tls
```

Open `https://127.0.0.1:5443` and accept the local self-signed certificate warning.

## Demo accounts

- Manufacturer: `manufacturer` / `manufacturer123`
- Admin: `admin` / `admin123`

## Demo flow

1. Login as manufacturer.
2. Upload `sample_firmware_v2.bin` or any `.bin`/`.txt` file.
3. Enter version `2.0.0`, vehicle `CAR-001`, and publish.
4. Open Vehicle Simulator.
5. Download and install the update.
6. Open Admin Dashboard and inspect audit logs.
7. Use the attack buttons to demonstrate rejection:
   - Tamper package
   - Invalidate signature
   - Replay/rollback old update

## Architecture

Manufacturer -> SHA3-256 -> ML-DSA-65 -> AES-256-GCM -> OTA Server -> TLS 1.3 -> Vehicle Simulator -> verification -> install/reject -> audit log -> Admin Dashboard.

## Important implementation note

The cryptographic choices are intentionally separated into `services/crypto_service.py` so the project can later be upgraded to a different PQC provider without rewriting the OTA workflow.

ML-DSA is standardized by NIST as FIPS 204. The current `cryptography` API exposes ML-DSA-65 from version 47 onward. The project therefore pins the dependency to `cryptography>=47`.


## Role-specific interface

- **Admin Dashboard:** system-level update and security monitoring. It does not display vehicle IDs or vehicle-specific tables.
- **Manufacturer Dashboard:** deployment-focused dashboard with vehicle IDs, vehicle model/firmware status, recent updates by vehicle, and deployment audit events.
- **Manufacturer navigation:** Dashboard, Manufacturer, Logout.
- **Admin navigation:** Dashboard, Vehicle Simulator, Audit Logs, Attacker Demo, Logout.
- **Attacker Demo:** separate admin-only page for simulated firmware/package, signature, and replay/rollback attacks.
- **Vehicle Simulator:** retained for the vehicle-side verification and installation demonstration.
