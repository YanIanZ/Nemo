#!/usr/bin/env bash
set -euo pipefail
tmp=$(mktemp -d)
pid=
cleanup() {
    if [[ -n $pid ]]; then kill -INT "$pid" 2>/dev/null || true; wait "$pid" || true; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
umask 077
openssl req -x509 -nodes -days 1 -newkey rsa:2048 -subj /CN=localhost \
    -addext 'subjectAltName=DNS:localhost' -keyout "$tmp/key.pem" \
    -out "$tmp/cert.pem" 2>"$tmp/openssl.log"
openssl req -x509 -nodes -days 1 -newkey rsa:2048 -subj /CN=nemo.test \
    -addext 'subjectAltName=DNS:nemo.test' -keyout "$tmp/sni-key.pem" \
    -out "$tmp/sni-cert.pem" 2>"$tmp/sni-openssl.log"
python3 - "$tmp" <<'PY'
import json, sys
from pathlib import Path
path = Path(sys.argv[1])
(path / "asset").write_bytes(b"synthetic")
(path / "nemo.json").write_text(json.dumps(dict(
    cache={"gtps-item-dat/123.dat": str(path / "asset")},
    listen="127.0.0.1:0", game="127.0.0.1:64645", login_host="localhost",
    certificate=str(path / "cert.pem"), private_key=str(path / "key.pem"), sni={"nemo.test": dict(
        certificate=str(path / "sni-cert.pem"), private_key=str(path / "sni-key.pem"))})))
PY
bin=${1:-target/debug/nemo}
"$bin" --check-config "$tmp/nemo.json" | rg -q '"event":"config_valid"'
# No unauthenticated external mode, even for private game addresses.
python3 - "$tmp" "$bin" <<'PY'
import json, subprocess, sys
from pathlib import Path
root = Path(sys.argv[1])
base = json.loads((root / "nemo.json").read_text())
for change in (dict(limits={"max_control_requests":0}), dict(limits={"max_control_requests":17}), dict(listen="0.0.0.0:443"), dict(game="10.8.0.1:17091"),
               dict(game="192.0.2.1:17091"), dict(trusted_proxies=["192.0.2.1"])):
    candidate = root / "external.json"
    candidate.write_text(json.dumps({**base, **change}))
    result = subprocess.run([sys.argv[2], "--check-config", candidate], capture_output=True, timeout=5)
    assert result.returncode != 0 and b"invalid QA endpoint configuration" in result.stderr
PY
if NEMO_QA_MOCK_PROXYCHECK=127.0.0.1:1 "$bin" --check-config "$tmp/nemo.json" >/dev/null 2>&1; then exit 1; fi
chmod 644 "$tmp/key.pem"
if "$bin" --check-config "$tmp/nemo.json" >/dev/null 2>&1; then exit 1; fi
chmod 600 "$tmp/key.pem"
"$bin" "$tmp/nemo.json" >"$tmp/log" &
pid=$!
for ((i=0; i<100; i++)); do
    if [[ -s "$tmp/log" ]]; then break; fi
    kill -0 "$pid"
    sleep .05
done
port=$(python3 -c 'import json,sys; print(json.loads(sys.stdin.readline())["listen"].rsplit(":", 1)[1])' <"$tmp/log")
url="https://localhost:$port/growtopia/server_data.php"
curl_qa=(curl --noproxy '*' --resolve "localhost:$port:127.0.0.1" --cacert "$tmp/cert.pem" --max-time 8 -sS)
printf 'server|127.0.0.1\nport|64645\ntype|1\nloginurl|localhost:%s\nmeta|-\nRTENDMARKERBS1001' "$port" >"$tmp/expected"
"${curl_qa[@]}" -f -X POST "$url" >"$tmp/actual"
cmp "$tmp/expected" "$tmp/actual"
for protocol in 1.1 2; do
    test "$("${curl_qa[@]}" --http"$protocol" -f -X POST -o "$tmp/protocol" -w '%{http_version}' "$url")" = "$protocol"
    cmp "$tmp/expected" "$tmp/protocol"
done
# macOS SecureTransport curl may reject --tls-max before making a request.
python3 - "$tmp" "$port" <<'TLS'
from http.client import HTTPSConnection
from pathlib import Path
import socket, sys, ssl
root = Path(sys.argv[1])
with socket.create_connection(("127.0.0.1", int(sys.argv[2])), timeout=5) as plain:
    plain.sendall(b"GET /player/login/dashboard HTTP/1.1\r\nHost: localhost\r\n\r\n")
    try:
        assert not plain.recv(1024).startswith(b"HTTP/")
    except ConnectionResetError:
        pass
for v in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
    ctx = ssl.create_default_context(cafile=root / "cert.pem")
    ctx.minimum_version = ctx.maximum_version = v
    conn = HTTPSConnection("localhost", int(sys.argv[2]), context=ctx, timeout=8)
    try:
        conn.request("POST", "/growtopia/server_data.php", b"")
        r = conn.getresponse()
        assert r.status == 200 and r.read() == (root / "expected").read_bytes()
    finally:
        conn.close()
TLS
curl --noproxy '*' --resolve "nemo.test:$port:127.0.0.1" \
    --cacert "$tmp/sni-cert.pem" --max-time 8 -fsS -X POST \
    "https://nemo.test:$port/growtopia/server_data.php" >"$tmp/sni"
cmp "$tmp/expected" "$tmp/sni"
test "$("${curl_qa[@]}" -o /dev/null -w '%{http_code}' "$url")" = 405
head -c 4097 /dev/zero >"$tmp/large"
test "$("${curl_qa[@]}" -o /dev/null -w '%{http_code}' --data-binary "@$tmp/large" "$url")" = 413
base=${url%/growtopia/server_data.php}
asset_url="$base/cache/gtps-v26-123/game/items.dat"
"${curl_qa[@]}" -f -D "$tmp/headers" "$asset_url" | cmp "$tmp/asset" -
etag=$(awk 'tolower($1)=="etag:" {print $2}' "$tmp/headers" | tr -d '\r')
test -n "$etag"
test "$("${curl_qa[@]}" -H "If-None-Match: W/$etag" -o /dev/null -w '%{http_code}' "$asset_url")" = 304
test "$("${curl_qa[@]}" -o /dev/null -w '%{http_code}' "$base/cache/key.pem")" = 404
test "$("${curl_qa[@]}" -o /dev/null -w '%{http_code}' "$base/player/growid/checktoken")" = 307
"${curl_qa[@]}" -D "$tmp/redirect" -o /dev/null "$base/player/growid/checktoken"
rg -qi '^location: /player/growid/validate/checktoken' "$tmp/redirect"
test "$("${curl_qa[@]}" -o /dev/null -w '%{http_code}' --data 'refreshToken=fixture' "$base/player/growid/checktoken")" = 307
"${curl_qa[@]}" -fL "$base/player/growid/checktoken" >"$tmp/refresh-get"
rg -Fq '"status":"error"' "$tmp/refresh-get"
"${curl_qa[@]}" -f --data 'refreshToken=used-fixture&clientData=fixture' \
    "$base/player/growid/validate/checktoken" >"$tmp/refresh"
python3 - "$tmp/refresh" <<'PYTEST'
import json, sys
with open(sys.argv[1]) as response:
    body = json.load(response)
assert body["status"] == "error"
assert "token" not in body
PYTEST
"${curl_qa[@]}" -f "$base/player/validate/close" | rg -Fq 'window.close();'
test "$("${curl_qa[@]}" -f "$base/healthz")" = "ready"
test "$("${curl_qa[@]}" -f "$base/readyz")" = "ready"
test "$("${curl_qa[@]}" -I -o /dev/null -w '%{http_code}' "$base/readyz")" = 200
python3 - "$port" "$tmp/cert.pem" <<'REUSE'
import http.client, ssl, sys
conn = http.client.HTTPSConnection("localhost", int(sys.argv[1]), timeout=4,
    context=ssl.create_default_context(cafile=sys.argv[2]))
conn.connect()
original = conn.sock
for i in range(16):
    conn.request("POST", "/growtopia/server_data.php", b"")
    response = conn.getresponse()
    assert response.status == 200 and response.read().startswith(b"server|")
    assert conn.sock is (original if i < 15 else None)
REUSE
rotate() {
    local name=$1 prefix=$2
    openssl req -x509 -nodes -days 1 -newkey rsa:2048 -subj "/CN=$name" \
        -addext "subjectAltName=DNS:$name" -keyout "$tmp/${prefix}key.pem" \
        -out "$tmp/${prefix}cert.pem" 2>"$tmp/rotate.log"
}
reload_tls() {
    kill -HUP "$pid"
    for ((i=0; i<100; i++)); do
        if rg -q '"event":"tls_reload","ok":'"$1"  "$tmp/log"; then return; fi
        sleep .05
    done
    return 1
}
cp "$tmp/cert.pem" "$tmp/old.pem"
rotate localhost ""
cp "$tmp/key.pem" "$tmp/sni-key.pem"
reload_tls false
curl --noproxy '*' --resolve "localhost:$port:127.0.0.1" --cacert "$tmp/old.pem" --max-time 5 -fsS -X POST "$url" | cmp "$tmp/expected" -
rotate nemo.test sni-
reload_tls true
"${curl_qa[@]}" -f -X POST "$url" | cmp "$tmp/expected" -
curl --noproxy '*' --resolve "nemo.test:$port:127.0.0.1" --cacert "$tmp/sni-cert.pem" \
    --max-time 5 -fsS -X POST "https://nemo.test:$port/growtopia/server_data.php" | cmp "$tmp/expected" -
kill -TERM "$pid"
wait "$pid"
pid=
rg -q '"event":"shutdown"' "$tmp/log"
python3 -B "$(dirname "$0")/operations.py" "$bin" "$tmp"
python3 -B "$(dirname "$0")/auth_deadline.py" "$bin" "$tmp"
