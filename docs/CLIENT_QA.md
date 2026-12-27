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

Kelp listener.rs currently admits a join only for the exact name KELP.
The stock default START can remain at Entering world. A fallback or explicit
denial belongs to the Kelp listener. No game-specific routing was added to Nemo.

With the stock client connected in slot 0, the independent ENet regression
joined the same loopback instance in slot 1 on protocol 230, received the
catalog and map, disconnected, failed replay, and completed subsequent fresh
and saved logins. This covers simultaneous admission and slot reuse only.
