# Sources: ferrite-imap

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`.

| Item | Source | Status |
|---|---|---|
| Commands, states, responses, wire syntax (atoms, strings, literals, sequence sets) | RFC 3501 | |
| FETCH items, BODY[section] and partials, ENVELOPE, BODYSTRUCTURE | RFC 3501 sections 6.4.5 and 7.4.2 | |
| SEARCH keys | RFC 3501 section 6.4.4 | Dates compare by UTC day. |
| When EXPUNGE may be sent (not during FETCH, STORE, SEARCH) | RFC 3501 section 7.4.1 | |
| STARTTLS, LOGINDISABLED, and refusing pipelined input after it | RFC 3501 section 6.2.1; RFC 8314 (port 993) | |
| Response codes PRIVACYREQUIRED, AUTHENTICATIONFAILED, NONEXISTENT, CANNOT, TOOBIG | RFC 5530 | |
| IDLE | RFC 2177 | |
| NAMESPACE | RFC 2342 | |
| ID | RFC 2971 | |
| UNSELECT | RFC 3691 | |
| SASL-IR, AUTHENTICATE PLAIN | RFC 4959, RFC 4616 | |
| LITERAL+ | RFC 7888 | |
| MOVE | RFC 6851 | Without UIDPLUS, so no COPYUID. |
| Special-use folders (`\Sent`, `\Drafts`, `\Trash`) | RFC 6154 | Sent is a view and Trash is always empty: our design. |
| APPEND, COPY, MOVE | RFC 3501 sections 6.3.11 and 6.4.7; RFC 6851 | An `OK` means it's stored. APPEND to Drafts is kept; to Sent, a copy of a message sent here (same Message-ID) is recognized and anything else is kept as an unfiled message shown in Sent; to Trash it's refused. COPY to Trash is refused and leaves the source untouched; MOVE to Trash kills. Sysop refiling between areas is one transaction: a move lets go of the source only once the target is live. Literals after login up to 8 MiB. |
| ALREADYEXISTS, TRYCREATE | RFC 5530; RFC 3501 | |
| Header fields and folding | RFC 5322 | |
| MIME: Content-Type and parameters, multipart boundaries, message/rfc822, multipart/digest defaults | RFC 2045, RFC 2046 | RFC 2231 parameter continuations and RFC 2047 encoded words are passed through as is. |
| Content-Disposition | RFC 2183 | |

Not tested yet against desktop or phone mail clients: only against the
protocol as written, in `crates/daemon/tests/imap.rs`.
