# macOS client acceptance

The local 5.63 run used the signed application copied to a disposable QA
directory. The executable matched the installed binary. The client had a
separate home, temporary directory and account store. Only loopback IP
connections were allowed. No real account files or saved player credentials
were imported. The signed bundle stayed unchanged.

## Reproduction conditions

1. Use an authorized local client installation and an isolated user profile.
   Keep the client's existing account data outside the test environment.
2. Use a trusted local discovery identity, loopback-only resolution and
   port 443. Run Nemo preflight and check /healthz. Check the actual UDP
   listener and private Kelp socket separately. Readiness covers HTTPS only.
3. Start Kelp QA with protocol 230, a fresh store, and a compatible local
   catalog. Compare the downloaded cache with the selected server catalog.

```sh
python3 -B tools/check_client_cache.py "$QA_APP" "$QA_CACHE" "$KELP_QA_ITEMS"
```

4. In Play Online, use a disposable account. Verify the Nemo dashboard, then
   select the KELP world explicitly. Check avatar, floor and world UI, console
   warnings, movement and return to world selection. Do not record credentials,
   raw tickets, player data or screenshots in the repository.

## Observations

On the local Mac the 5.63 WebView reached the dashboard. Nemo returned login
success. Kelp accepted protocol 230 and recorded refresh_item_data and
join_request. World selection, avatar, floor, world HUD and movement were
visible. A subsequent login sent the saved cookie. This does not establish
two-client visibility, authoritative movement reconciliation or durable sessions.

The initial isolated cache lacked game textures and used a v18 catalog.
The console displayed temporary tilesheet warnings. The installed client's
v27 catalog matched the local QA reference byte for byte (25,082 entries).
After switching to that catalog and providing read-only access to existing
local texture files under the isolated cache/game, the repeated world test
showed connection messages without those warnings. Both inputs changed.
The check covers length-prefixed c_items references and file presence only.
It does not validate every asset or decode textures.

The initial stock client run stalled on START. Kelp 42715c1 now resolves
START to KELP and explicitly rejects invalid destination names. The paired
ENet regression exercises the alias. Stock client retesting remains open.

With the stock client connected in slot 0, the independent ENet regression
joined the same loopback instance in slot 1 on protocol 230, received the
catalog and map, disconnected, failed replay, and completed subsequent fresh
and saved logins. This covers simultaneous admission and slot reuse only.

### Internal macOS logout and device limits

Build with `cargo build --locked --features qa-native-refresh`. A local
WebKit dashboard POST after Logout (null Origin, Sec-Fetch-Site none,
no Referer, no media type, no native field pair) requests manual login.
Nemo sends v1 operation 5 with the saved cookie, clears it and rotates the
form token. The client gives no logout callback at click time. Revocation
occurs on the next matching POST. Normal checktoken uses a ten-second
one-use continuation. Missing or stale cookies return to the login page.
Keep this compatibility option confined to loopback.

Network and form limits also consider supplied device_id, HWID, fingerprint,
RID and WK. These are optional untrusted claims. Per-process HMAC tags
avoid persisting raw identifiers. Counts use IPv4 or IPv6 /64 plus each
tag. Registration budgets are 12 per network and 3 per form or device
in 600 seconds. Login budgets are 60 and 12 per minute respectively.
Only configured trusted proxies can provide a forwarded IP. Loopback
clients share an IP budget. These limits cannot prove hardware identity.

Run `python3 -B tests/native_logout.py KELP_TARGET NEMO_BINARY` using
disposable accounts and the paired ENet helper. The test checks manual
login, rejection of the old session, another account and device limits.
