# Run Nemo locally

This walkthrough starts a disposable HTTPS gateway on loopback. It uses a temporary TLS certificate and a deliberately absent Kelp control socket. You can inspect the login interface and confirm that readiness detects the missing dependency. No account or game data is created.

## 1. Prepare the workspace

Use macOS or Linux with Rust, Cargo, Git, OpenSSL, curl and Python 3. Follow the [Comfort setup guide](COMFORT_INTEGRATION.md) to fetch the pinned dependencies. The commands below assume a shell in the Nemo repository root.

```sh
export CARGO_TARGET_DIR="$PWD/target"
cargo build --frozen --bin nemo
```

## 2. Create a disposable identity

Run these commands in the same shell. The private key stays outside the repository. This certificate is only for local testing.

```sh
qa=$(mktemp -d)
chmod 700 "$qa"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" \
  -keyout "$qa/key.pem" -out "$qa/cert.pem"
chmod 600 "$qa/key.pem"

cat > "$qa/nemo.json" <<JSON
{
  "deployment_mode": "local",
  "listen": "127.0.0.1:8443",
  "game": "127.0.0.1:64645",
  "login_host": "localhost",
  "certificate": "$qa/cert.pem",
  "private_key": "$qa/key.pem",
  "control_socket": "$qa/control.sock"
}
JSON
```

## 3. Validate and start

```sh
target/debug/nemo --check-config "$qa/nemo.json"
target/debug/nemo "$qa/nemo.json" >"$qa/events.log" &
nemo_pid=$!
```

Wait for the `ready` event in the local log. If port 8443 is busy, select an unused loopback port in the configuration and adjust the URL below.

## 4. Verify TLS and readiness

```sh
for path in healthz readyz player/login/dashboard; do
  curl --noproxy '*' --cacert "$qa/cert.pem" --ipv4 -sS \
    -o /dev/null -w "$path  %{http_code}\\n" "https://localhost:8443/$path"
done
```

| Path | Expected HTTP status | What it checks |
| --- | --- | --- |
| `/healthz` | 200 | The HTTPS process is responsive |
| `/readyz` | 503 | The configured Kelp socket is absent |
| `/player/login/dashboard` | 200 | The independent login interface renders |

For browser testing, use a locally trusted development certificate with the correct hostname. Keep certificate verification enabled. Never enter real credentials in a disposable environment.

## 5. Stop the test instance

```sh
kill -TERM "$nemo_pid"
wait "$nemo_pid"
```

Remove the temporary directory after reviewing the test results. Keep its private key out of source control.

## Connect the services

For a working game login, use the [paired integration runner](qa/KELP_INTEGRATION.md). The runner provisions disposable accounts, TLS identities and ENet clients. A persistent installation requires the exact Kelp game address and its private control socket under the same service UID. Follow the [deployment guide](../DEPLOYMENT.md) before changing network profiles.

For Google portal access, follow [Google OpenID Connect](auth/GOOGLE_SSO.md). The OAuth client secret belongs in the service environment. Do not include it in the JSON file.
