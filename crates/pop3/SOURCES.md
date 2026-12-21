# Sources: ferrite-pop3

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`.

| Item | Source |
|---|---|
| Commands, states (authorization, transaction, update), dot-stuffing | RFC 1939 |
| CAPA | RFC 2449 |
| STLS | RFC 2595 | Pipelined input after STLS is refused. |
| Implicit TLS (port 995), and passwords only under TLS | RFC 8314 | Cleartext USER/PASS gets `[AUTH]` unless from loopback or `plaintext_auth = true`. |
| Response codes `[AUTH]`, `[IN-USE]`; RESP-CODES in CAPA | RFC 2449, RFC 3206 | |
| Exclusive mailbox access in the transaction state | RFC 1939 section 4 | One session per mailbox; the lease ends however the session does. |
| Message sizes | RFC 1939 section 11 | Counted on the form sent: CR LF line endings and a final CR LF. |
