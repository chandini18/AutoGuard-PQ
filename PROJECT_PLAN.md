# AutoGuard-PQ Build Plan

## Implemented in this first build

1. Manufacturer upload portal
2. SHA3-256 integrity hash
3. ML-DSA-65 signature and verification
4. AES-256-GCM encryption/decryption
5. OTA package storage
6. Simulated vehicle
7. Version validation
8. Timestamp validation
9. Replay/rollback validation
10. Audit logging
11. Admin dashboard
12. Attack simulation controls
13. Optional HTTPS/TLS 1.3 server

## Next enhancement stages

- Real vehicle registration and API tokens
- Per-vehicle encryption keys instead of a prototype server-side AES key
- Signed JSON manifests as standalone package metadata
- Certificate-based mutual TLS
- Background deployment queues
- Multi-vehicle rollout groups
- Rate limiting and stronger authentication
- Dashboard charts and downloadable audit reports
- Automated pytest integration tests
- Docker deployment
- Performance benchmark: signing, encryption, verification and package size
