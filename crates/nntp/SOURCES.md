# Sources: ferrite-nntp

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`.

| Item | Source | Status |
|---|---|---|
| Commands, response codes, multi-line blocks and dot-stuffing, article numbers, empty-group marks | RFC 3977 | |
| CAPABILITIES, MODE READER, LIST ACTIVE/NEWSGROUPS/OVERVIEW.FMT/HEADERS | RFC 3977 sections 5 and 7.6 | |
| OVER and HDR, overview fields | RFC 3977 section 8 | XOVER and XHDR are the older names, answered the same way. |
| NEWGROUPS, NEWNEWS, two-digit years | RFC 3977 sections 7.3 and 7.4 | A group's creation time is its area's UIDVALIDITY. |
| Wildmat | RFC 3977 section 4 | |
| AUTHINFO USER/PASS | RFC 4643 | No SASL. |
| STARTTLS, and refusing pipelined input after it | RFC 4642 | |
| Article headers (Path, Message-ID, Newsgroups, Distribution) | RFC 5536 | Added when the stored message lacks them. |

Not tested yet against newsreaders: only against the protocol as written, in
`crates/daemon/tests/nntp.rs`.
