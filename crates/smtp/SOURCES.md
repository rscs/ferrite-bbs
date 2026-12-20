# Sources: ferrite-smtp

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`.

| Item | Source | Status |
|---|---|---|
| Commands, replies, enhanced status codes | RFC 5321; RFC 3463 (enhanced status codes) | |
| EHLO extensions: 8BITMIME, SIZE, PIPELINING | RFC 6152, RFC 1870, RFC 2920 | |
| Dot-stuffing, CRLF, line limits | RFC 5321 sections 4.5.2 and 4.5.3.1 | |
| MX selection and the implicit MX | RFC 5321 section 5.1 | |
| STARTTLS, and refusing pipelined input after it | RFC 3207 | |
| Implicit TLS (port 465) | RFC 8314 | |
| AUTH, PLAIN, LOGIN | RFC 4954, RFC 4616; LOGIN is the de facto `Username:`/`Password:` exchange | |
| `with ESMTPS` / `ESMTPSA` in the trace line | RFC 3848 | |
| `Received:` trace line | RFC 5321 section 4.4 | |
| `user%host@us` local source routing | Long-standing convention, used by the author's JNOS rewrite rules | |
| `XLZW` (JNOS LZW compression) | Observed in the author's JNOS configuration (`smtp sendlzw/reclzw`) | Not offered; a client trying it gets 502. **Unverified** whether stock JNOS falls back. Needs the SMTP capture. |
