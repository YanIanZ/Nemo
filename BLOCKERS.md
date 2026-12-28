# Remaining release blockers

1. Retest the START alias and failed-entry response in the stock WebView and game client.
2. Verify two real clients, observer synchronization, authoritative movement,
   disconnect, restart and reconnect. See [client evidence](docs/CLIENT_QA.md).
3. Measure authentication tails under sustained load. The reproduced HTTP 408
   now has a separate control deadline. Kelp can still return zero for busy or denial.
4. Before public ingress, review deployment permissions, external proxy policy,
   capacity, certificate supervision, dependency audit and recovery drills.
5. Verify native refresh payload shape and cookie continuity after full client
   restart using [the QA procedure](docs/SAVED_LOGIN.md). Coordinate native
   refresh grant exchange with Kelp before supporting cookieless login.
6. Exercise concurrent HTTP/2 reset and drain behavior, stock WebView ALPN,
   hosted CI and equivalent authorized performance workloads. Automated ACME,
   persistent disk caching and DoH remain disabled.
