# Local delivery load

One run per condition on macOS 27.0.1 arm64, Python 3.9.6, 16 GiB physical
memory, soft descriptor limit 4096. The supplied debug binary was used
unchanged. Both JSONL files contain its SHA-256, the generator hash and
timestamps in UTC. No public endpoint, user account or customer catalog
participates.

## Reproduce from the Nemo root

Use an isolated machine with Python 3.9+, OpenSSL and the supplied binary.
The script launches a new loopback process and TLS origin for each row and
stops both before moving on. It does not accept a network target.

```sh
binary=/tmp/comfort14-qa.9QutdrFR/Nemo/debug/nemo
python3 -B tests/load_delivery.py "$binary" > /tmp/load-local.jsonl
python3 -B tests/load_delivery.py "$binary" --levels 100 --cap 4 > /tmp/load-smoke.jsonl
```

Choose a subset with `--levels 100 500 1000 2500 5000`. A level is one
simultaneously offered batch. Workers take jobs from the batch until the
queue is empty or eight seconds have elapsed. The per-attempt deadline
is three seconds or the remaining batch budget, whichever is shorter.
`--cap` defaults to 128 and is bounded by 256, one third of the soft
descriptor budget after reserving 64 descriptors, and one worker per
32 MiB physical memory. No OS limits are raised. Each worker opens a new
TLS connection per request. The service limits active connections to 64.
A wave of 5,000 therefore does **not** measure 5,000 simultaneous sockets.

## Workload

Each eight requests cycle through the following operations, starting at
the first on each wave.

1. GET a 32 KiB synthetic object through the HTTPS origin cache.
2. GET a versioned 128 KiB synthetic catalog and check its complete body.
3. GET a 4 KiB static asset.
4. POST discovery and check its loopback destination.
5. GET the catalog with If-None-Match set to the wildcard.
6. GET an unknown key to exercise 404.
7. POST an empty login to an unconfigured gateway to exercise 503.
8. GET readiness.

Cold starts with an empty origin cache. Warm primes the origin object
once and waits 500 ms before the wave. Static assets always load at
startup. Measured origin fetches were one per cold wave and zero per warm
wave. Warmup is excluded from latency and status counts. The child CPU
delta includes startup, any warmup and shutdown. No linked Kelp login
or credential verification was measured.

## Results

All offered jobs started. Latencies below are nearest-rank milliseconds
for validated 200 and 304 responses, including connection setup and TLS,
excluding queue delay. JSONL also reports all-attempt latency and time
from wave start, status counts by route, throughput and CPU seconds.

| Cache | Offered | Peak client jobs | 200 | 304 | 404 | 503 | IP drops | Success p50 | p95 | p99 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| cold | 100 | 100 | 34 | 7 | 6 | 6 | 47 | 147.681 | 152.109 | 152.179 |
| warm | 100 | 100 | 34 | 7 | 6 | 6 | 47 | 175.745 | 176.858 | 176.928 |
| cold | 500 | 128 | 39 | 7 | 7 | 6 | 441 | 151.344 | 183.142 | 183.246 |
| warm | 500 | 128 | 39 | 8 | 6 | 6 | 441 | 162.121 | 162.515 | 177.012 |
| cold | 1000 | 128 | 40 | 7 | 7 | 7 | 939 | 159.455 | 192.279 | 192.354 |
| warm | 1000 | 128 | 42 | 8 | 6 | 6 | 938 | 219.041 | 225.947 | 226.117 |
| cold | 2500 | 128 | 45 | 10 | 8 | 7 | 2430 | 152.699 | 188.667 | 188.913 |
| warm | 2500 | 128 | 45 | 8 | 9 | 8 | 2430 | 174.783 | 180.489 | 180.759 |
| cold | 5000 | 128 | 55 | 8 | 10 | 8 | 4919 | 163.6 | 199.893 | 200.049 |
| warm | 5000 | 128 | 51 | 12 | 10 | 9 | 4918 | 184.076 | 188.318 | 188.893 |

For every row, client connection resets matched the server's connection
IP-drop counter. There were zero HTTP 429 responses. Every 404 came
from the intentional miss and every 503 from the unavailable login route.
The separate four-worker smoke run also reported 33 connection drops out
of 100 attempts in each condition. All traffic shares one loopback source
and the client and server share the machine. These results characterize
local admission under bursts. They cannot establish production capacity,
cache speedups, multi-IP behavior, or a comparison with before.jsonl,
which uses a different mix and connection reuse.
