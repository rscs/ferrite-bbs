# Sources: ferrite-mailbox

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`.

| Item | Source | Status |
|---|---|---|
| Command set (`L`, `R`, `S`/`SP`/`SB`/`ST`, `K`, `A`, `N`/`NH`, `X`, ...) | Classic MBL/RLI and JNOS user documentation conventions | The prompt and listing wording is this project's own. **Unverified** against JNOS output; adjust once captures or user feedback exist. |
| SID `[NAME-VER-FLAGS]` | F6FBB forwarding protocol documentation (SID format) | Flags advertised are limited to what's implemented (H, M, $). |
| Stored message format (headers, `Message-Id: <BID@call.bbs>`, `X-BBS-Msg-Type`, mbox envelope) | Observed in the author's JNOS spool, so imported and new mail look alike | |
| Guest login with read-only access | JNOS `univperm` behavior, as described in the author's `ftpusers` comments | |
| Finger gateway | RFC 1288 | |
| White Pages update lines (`On YYMMDD CALL/T @ HOME zip ZIP NAME QTH`, with `?` for unknown fields) | Observed in the author's JNOS `update.wp`; the field order after `zip` is inferred | **Unverified** until a received WP update is compared. Incoming updates sent to `whitepages`/`wp` are read, not filed. |
