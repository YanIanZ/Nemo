# Paired acceptance

Use the [Comfort build prerequisite](../COMFORT_INTEGRATION.md). Build Kelp from an isolated archive of commit `11b3ed00db269d7edbbe43c242e23aa36ff1bbe7` using its locked Cargo dependencies and its documented ENet source. The path below refers to the archive. Set ENET to the prepared ENet source directory. Never use a live database or socket.

```bash
set -euo pipefail
K="$PWD/target/game"
T="$K/target"
(cd "$K" && bash tools/build_transport.sh "$ENET" target/transport && cargo build --locked)
cargo build --frozen --bin nemo
N="$PWD/target/debug/nemo"
python3 -B "$K/tools/nemo_accept_qa.py" "$T/debug/kelp-server" "$T/transport" "$N" --late
python3 -B tests/kelp_integration_matrix.py "$K" "$T" "$N" target/az.json
python3 -B tests/kelp_lifecycle.py "$K" "$T" "$N"
python3 -B tools/qualify_0_9_1.py --mode preflight --bin-dir target/debug --kelp-target "$T"
cargo build --frozen --features qa-native-refresh --bin nemo
cp "$N" target/native.new
mv target/native.new target/native-qa
cargo build --frozen --bin nemo
python3 -B tests/native_logout.py "$T" target/native-qa
for proto in 228 230; do
  for mode in direct handoff; do
    qa=(python3 -B tests/kelp_qa.py "$T" --protocol "$proto")
    if [[ "$mode" == handoff ]]; then qa+=(--handoff); fi
    "${qa[@]}" --nemo "$N"
    ENET_QA_DROP_AFTER_SPAWN=1 "${qa[@]}" --nemo "$N" --observers
    "${qa[@]}" --nemo target/native-qa --native-resume
    "${qa[@]}" --nemo target/native-qa --resume-menu
  done
done
python3 -B tests/kelp_qa.py "$T" --protocol 228 --handoff --late-logout --nemo "$N"
# macOS with Swift and WebKit
python3 -B tests/kelp_qa.py "$T" --protocol 230 --handoff --webkit --webkit-restart --nemo "$N"
```

Keep assertions enabled. Scripted and WebKit phases use separate gateway processes to prevent shared loopback counters. The A–Z fixture isolates the account-throttle test from prior subnet failures. Y seeds independent test accounts, admitting four concurrent control operations. X and Z require real 429 responses. G actually waits 121 seconds and H uses the ENet denial mode. J removes the session cookie synthetically. The separate late runner verifies real elapsed time.

Hosted Ubuntu uses a separately pinned public Kelp revision. Signed registry checks remain available through the explicitly authorized legacy workflow input only. See [evidence](../migration/REGRESSION_REPORT.md).
