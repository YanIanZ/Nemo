# Kelp control v1

Nemo owns HTTPS forms, browser cookies, throttling, provider calls and discovery. Kelp owns credential checks, durable accounts, restrictions, ticket redemption and gameplay. No second credential database exists. Use a private Unix socket, owned by the same service UID. Nemo checks the socket type, owner and connected peer credentials. WireGuard carries private gameplay and does not replace the Unix socket.

Each connection carries one request. Binary frame `ff 01 op name_len secret_len name secret` uses unsigned byte lengths, a name of at most 20 bytes and a secret of at most 128 bytes. A token field is a one-byte length followed by the token. Empty names have length zero.

| Op | Input | Reply |
|---|---|---|
| 1 | account, password | 1 created, 0 refused. Successful registration continues with op 3 |
| 3 | account, password | ticket and browser token, or 0 |
| 4 | empty, live browser token | rotated ticket and browser token, or 0 |
| 5 | empty, targeted browser token | 1 confirmed, 0 final stale or consumed |
| 6 | intended account, remembered grant | browser token or 0. Kelp validates and consumes the grant |
| 7 | account, password | op 3 success format or 0 plus reason byte 0 indeterminate, 1 unknown, 2 wrong password |

The first legacy single-byte 0 followed by closure on op 7 permits op 3 fallback. A disconnect before any response, malformed frame or timeout fails closed. A truncated first refusal is indistinguishable from a legacy refusal. Kelp should expose explicit versioned capabilities if that distinction becomes necessary. Never retry an uncertain issuance automatically. Each control operation has an 11-second deadline. Busy and unavailable paths use 503, timeout uses 504, invalid credentials get a generic 401 and throttling uses 429.

[Logout](../auth/LOGOUT_COORDINATION.md) · [Tickets](../auth/TICKET_LIFECYCLE.md)
