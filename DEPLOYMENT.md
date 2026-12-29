# Single-node staging

Follow README for TLS, discovery, Kelp socket and loopback defaults.
Build with locked dependencies and authorized internal Comfort access.
Do not enable qa-native-refresh in production. Use a dedicated account,
a read-only verified release replica and an offline signer. Merge these
optional fields into a separate candidate config using real pins.

```json
{
  "registry": {
    "root": "/srv/nemo/replica",
    "public_key": "REPLACE_WITH_64_LOWERCASE_HEX",
    "release": "REPLACE_WITH_SIGNED_MANIFEST_SHA256"
  }
}
```

Check with `nemo --check-config candidate.json`, start an isolated instance
with `nemo candidate.json`, verify /healthz and smoke test HTTPS from the
authorized client. Stage all Kelp processes per KELP_INTEGRATION.md.
Route traffic only after all checks pass. Keep the old instance and pin
for rollback. Reverting TLS alone does not restore an item snapshot.

Regional replicas can use Source::sync against a pinned trusted origin.
Warm and verify each before changing upstream routing. Cache only immutable
/cache/sha256/ objects long term. Never cache authentication, dashboard or
control traffic. Preserve Range and validators. Require trusted proxy
settings and upstream bandwidth, connection and volumetric attack controls.
Automated failover, managed object storage, live multi-region promotion,
a production soak and network impairment tests are pending.
