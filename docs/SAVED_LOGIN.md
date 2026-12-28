# Saved login investigation

The local GTYD source in GTYD/source/http/router.hpp (lines 85–92, 193–202,
235–238 and 265–326) implements the following compatibility behavior.

* The dashboard carries a client payload in a hidden field. The validation
  response is JSON served as HTML. A 307 preserves the checktoken POST.
* The final handler accepts refreshToken and clientData as form fields,
  JSON strings or a form encoded inside a single key. It rebuilds the token
  with fresh client data and removes the registration marker.
* GTYD can replay encoded account credentials. Base64 offers no secrecy.
  Never import this mechanism, copy user tokens or log the requests.

Nemo uses the same redirect and HTML response convention. It issues a
single-use Kelp game ticket and keeps the rotating browser secret in a
host-only cookie. A native HTTP stack may have a different cookie jar from
the WebView. Seeing a cookie on dashboard alone cannot establish that the
native checktoken request receives one.

## Disposable stock client test

Use an isolated QA profile and synthetic account. Enable trace_auth on the
loopback instance. Sign in, reconnect, fully quit and reopen within 15
minutes with Kelp still running, then repeat after Kelp restarts. Compare
dashboard, checktoken and refresh events separately. Restart Nemo between
runs if its 100-event budget is exhausted. Keep only aggregate results.

* A refresh_shape of form, wrapped_form or json indicates both nonempty
  fields. It says nothing about validity. Null means no body classification.
* If checktoken has a pair but refresh has none, inspect redirect handling.
  If refresh has a pair and no session cookie, the browser-only path cannot
  authorize it. HTTP 200 can still carry a sign-in error. Check the issuance
  flag and actual game admission.
* If no checktoken appears, verify whether the client retained the initial
  login result. If a cookie reaches refresh but no replacement is issued,
  check expiry, rotation, Kelp restart and control availability.

A cookie-independent path requires coordination with Kelp. Specify version
negotiation, separate single-use admission and rotating refresh credentials,
atomic consumption, revocation, expiry, replay and restart behavior. Verify
what the client actually stores and sends before choosing a wire format.
Never accept an old game ticket or clientData as proof of identity.

## Game handoff is a separate candidate

GTYD/source/src/World/WorldInfo.h around line 26664 sends SetHasGrowID
with a nonempty final field before OnSendToServer. Kelp 5efd553 in
src/logon.rs deliberately sends the account name and an empty final field.
This difference could affect native persistence independently of WebView
cookie lifetime. The GTYD implementation transmits a password and must
never be copied.

Check for a returning POST to dashboard containing native field names
tankIDName and tankIDPass. Observe presence only. Compare with the
checktoken flow above. Neither source inspection nor synthetic login proves
which storage path stock 5.63 uses. Any native grant should be opaque,
short lived, scoped to resume, rotated by Kelp and invalidated on logout.
Do not put browser cookies, passwords or game tickets in that field.

Kelp control v1 reserves operation 5 for account-wide logout. A separate
experimental native-resume worktree assumes a different operation 5.
Do not combine those protocols. Agree on a distinct operation and explicit
capability before implementing native grant exchange.

With trace_auth enabled, native_fields is true only when the dashboard
body contains both nonempty native fields in raw lines or a form key.
False means no matching pair in those shapes. Null means unclassified.
This signal cannot establish whether the values are valid or persistent.

## Menu and handoff regression

Build both debug binaries and the matching Kelp ENet tools. From Nemo on
macOS 14 or later run

    python3 -B tests/kelp_qa.py ../Kelp/target --protocol 230 --handoff --webkit-restart --observers

The first WebKit process registers a synthetic account and stops at the
menu. A second process reuses its isolated data store and checks the same
GrowID at the menu. Cleanup removes the store. Omit --webkit-restart on Linux.
Run again without --handoff to exercise direct admission.

The optional redirect requires a matching Kelp build. GTYD PacketHandler.h
uses zero for the numeric token. This experiment sends a positive single-use
token and a temporary user alias, then reconnects to the same loopback port.
Only the synthetic three-field reconnect envelope is tested. The password
field stays empty. WebKit resume relies on a browser cookie. The consumed
pair cannot authenticate a subsequent launch.

Stock 5.63 acceptance is still open. In a disposable profile check the
“Logged in as” panel after reaching world selection without joining, then
after a cold start. Record only whether the panel and expected name appear.
