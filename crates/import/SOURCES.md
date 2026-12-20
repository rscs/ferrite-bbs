# Sources: ferrite-import

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`. JNOS
file formats are described from the files themselves, as found in the author's own
JNOS 2.0 installation (snapshot of 2026-12-20). They were never taken from JNOS
source code.

| Item | Source | Notes |
|---|---|---|
| Area files (`mail/<area>.txt`) | Observed files | mbox-style `From sender ctime-date` separators. RFC 822 headers. CRLF line endings. Mixed 8-bit encodings. A separator follows a blank line or the start of the file. |
| JNOS headers `X-BBS-Msg-Type`, `X-BBS-Hold`, `X-Forwarded-To`, `X-JNOS-User-Port` | Observed files | Only `Age` was seen as a hold reason. Other values are kept as `other` with the original text. |
| BID in `Message-Id: <BID@host.bbs>` | Observed files | 1,126 of 1,127 messages. An internet Message-Id (non-`.bbs` host) carries no BID. |
| `.inf` files | Observed files | All empty in the snapshot. Non-empty ones are reported, not interpreted. |
| `areas` | Observed file | `name description` lines, plus `-` separator and `#` comment lines. |
| `history` | Observed file | `BID epoch-seconds` per line. |
| `users.dat` | Observed file | Login, last login (epoch seconds), flags, then `-n` name, `-h` home BBS, `-e` email, and a trailing token. Only those named fields are interpreted. The full line is kept verbatim. No read pointers were found in it. |
| `wp/wpages`, `wp/wpagebbs` | Observed files | `call@bbs epoch` (one entry used `%` instead of `@`), and `HIERARCHY epoch`. |
| Dates | RFC 2822 sections 3.3 and 4.3 (obsolete syntax: two-digit years, zone names) | |
| mbox | Common mbox convention | No escaping of `>From` lines was observed or assumed. |
