# Sources: ferrite-web

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`.

| Item | Source |
|---|---|
| HTTP | Provided by `axum`/`hyper` (MIT) |
| Session cookie attributes (`HttpOnly`, `SameSite=Strict`, `Max-Age`) | RFC 6265, and the SameSite cookie specification draft |
| HTML escaping of every displayed value | OWASP XSS prevention guidance |
| Finger server (in the daemon) | RFC 1288; forwarding refused per its security section |
| HTTPS | rustls through `ferrite-tls`; handshakes in their own tasks |
| Atom feeds | RFC 4287; entry and feed ids are `tag:` URIs (RFC 4151) |
| HTTP Basic authentication for feeds | RFC 7617 |
