# Sources: ferrite-mailbox

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`.

| Item | Source | Status |
|---|---|---|
| Command set (`L`, `R`, `S`/`SP`/`SB`/`ST`, `K`, `A`, `N`/`NH`, `X`, ...) | Classic MBL/RLI and JNOS user documentation conventions | The prompt and listing wording is this project's own. **Unverified** against JNOS output; adjust once captures or user feedback exist. |
| SID `[NAME-VER-FLAGS]` | F6FBB forwarding protocol documentation (SID format) | Flags advertised are limited to what's implemented (H, M, $). |
| Stored message format (headers, `Message-Id: <BID@call.bbs>`, `X-BBS-Msg-Type`, mbox envelope) | Observed in the author's JNOS spool, so imported and new mail look alike | |
| Guest login with read-only access | JNOS `univperm` behavior, as described in the author's `ftpusers` comments | |
| Sysop over radio: a callsign-only login (AX.25, NET/ROM) gets no sysop commands until `SYSOP` and a one-time code | Our design. The idea of a separate sysop step over RF comes from how other packet systems are described to behave (not their code) | The station's choice: one-time codes, not a challenge on a shared string, so nothing reusable is heard on the air. |
| One-time codes (`src/totp.rs`): HOTP with HMAC-SHA1, dynamic truncation, 6 digits; TOTP with 30-second steps from the Unix epoch, a step either side accepted, each step once | RFC 4226 (HOTP), RFC 6238 (TOTP) | **Checked** against RFC 4226 appendix D (counters 0-9) and RFC 6238 appendix B (the SHA-1 rows, as six digits). HMAC from `ring`. |
| The secret shown for setup: base32 without padding, and an `otpauth://totp/ISSUER:ACCOUNT?secret=...&issuer=...` URI in a QR code | RFC 4648 section 6 (base32); the Key Uri Format published for authenticator apps | Base32 **checked** against RFC 4648 section 10. The URI is **unverified** against a particular app until scanned; any app that takes the key typed in works regardless. QR encoding by the `qrcode` crate. |
| Finger gateway | RFC 1288 | |
| White Pages update lines (`On YYMMDD CALL/T @ HOME zip ZIP NAME QTH`, with `?` for unknown fields) | Observed in the author's JNOS `update.wp`; the field order after `zip` is inferred | **Unverified** until a received WP update is compared. Incoming updates sent to `whitepages`/`wp` are read, not filed. |
