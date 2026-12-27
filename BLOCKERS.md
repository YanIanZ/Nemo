# Remaining release blockers

1. Kelp QA accepts only KELP. START can stall without a response.
2. Verify two real clients, observer synchronization, authoritative movement,
   disconnect, restart and reconnect. See [client evidence](docs/CLIENT_QA.md).
3. Isolate the intermittent HTTP login failure seen in one integration rerun.
   Preserve status and timing without retaining any credential material.
4. Before public ingress, review deployment permissions, external proxy policy,
   capacity, certificate supervision, dependency audit and recovery drills.
