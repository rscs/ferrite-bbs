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
| `XLZW` (JNOS LZW compression) | Observed in the author's JNOS configuration (`smtp sendlzw/reclzw`) | Not offered; a client trying it gets 502. **Checked 2026-12-22** against stock JNOS 2.0r-rc with `smtp sendlzw on` and `reclzw on`, in an isolated test pair: JNOS sends to ferrite in plain SMTP (EHLO, MAIL, RCPT, DATA) without trying `XLZW`, and takes ferrite's plain SMTP. JNOS's own EHLO reply lists no extensions. What JNOS does with a peer that offers LZW isn't tested. |
| Acceptance: one reply for the whole message, stored for every recipient or none | RFC 5321 sections 4.2.5 and 6.1 | A `250` covers all recipients; any failure stores nothing and answers `451`, so a retry can't duplicate. |
| Client replies: 251 to RCPT, HELO when EHLO is unknown (500, 502, 504) | RFC 5321 sections 3.4 and 4.1.4 | |
| Null MX | RFC 7505 | A permanent failure, with no fallback to the domain's address. |
| No MX records: the domain itself; NXDOMAIN: no such domain | RFC 5321 section 5.1 | Decided from hickory-resolver's typed error (response code), not its wording. |
| Retries | Our schedule (1 min to 12 h), with the next attempt time stored | The queue asks for what's due before limiting the batch. A delivery the store couldn't record isn't repeated while the daemon runs. Each delay counts from when the failed attempt ended (F130). The give-up window counts from when the delivery became eligible: queued, released from a hold, or requeued by a sysop, which starts a new window (F129). |
| No final reply after the end of data | RFC 5321 sections 4.1.1.4 and 4.5.4.1 (the 250 after the terminator is the acceptance; the client retries a transaction that didn't complete); RFC 1047 (a lost reply after the final dot is the duplicate case) | Our policy, after review 16 (F120). A delivery counts as sent only on that 250. If the terminator went out and the connection then closes, errors, or times out without a reply, the attempt is *unconfirmed*: retried like a temporary failure, but noted on the delivery with the peer, phase, and time. No other MX host is tried in that pass. `forward unresolved`, the web's forward queue, and the startup log list it until it's confirmed sent. An explicit 4xx or 5xx settles it as before. |
| The sender of outbound internet mail: `user@hostname` for a user here, `user%their.bbs.address@hostname` for one elsewhere, in the envelope and the `From:` header (the stored message keeps its BBS address) | Our design; the `%` form is what JNOS 2.0r-rc sends (observed in the isolated test: `q1abc%q1abc.#nyc.ny.usa.noam@q2xyz.example.org`) | Only with `[station] hostname`; `check-config` warns when `!smtp` is routed without it. A reply comes back to the SMTP listener, which delivers `user@hostname` locally and routes the `%` form on. |
