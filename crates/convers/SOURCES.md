# Sources: ferrite-convers

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`. No
convers or JNOS source was read. The host protocol comes only from captures
of a live link between JNOS 2.0r-rc and a convers hub (kept private, outside
the repo): 2026-12-20, and 2026-12-22, when a JNOS user sent a private
message, joined and left a channel, and typed a 400-character line, and an
IRC user on the hub answered each. Anything beyond what they showed is
**unverified**.

| Item | Source | Status |
|---|---|---|
| Framing: `/ 0xFF 0x80` before each host line; LF or CR LF endings; `*` lines as text for people | Observed | Verified against the capture. We send CR LF, as JNOS did. |
| `HOST <name> <software> <flags>` first, then `USER` lines for local users in channels | Observed (JNOS's side) | We send flags `up`, as JNOS did. What hub flags such as `Aadmpunfi` mean: unknown. |
| The hub's state dump after `HOST`: `DEST`, `USER`, `OPER`, `MODE`, `TOPI` | Observed | Parsed. |
| `USER <name> <host> <time> <old> <new> [text]`, -1 for no channel | Observed both ways | Join, leave, and switch seen. The `~` some hosts put before the text: meaning unknown, shown as is. |
| `CMSG <name> <channel> <text>` | Observed both ways | Verified. |
| `UMSG <from>[:<nick>] <to> <text>` | Observed both ways (2026-12-22) | Verified: JNOS sends `UMSG <from> <to> <text>`, as we do, and the hub delivered it to an IRC user. JNOS follows it with an empty line; we don't. |
| `TOPI <name> <host> <time> <channel> <text>` | Observed from the hub only | Sending: **unverified**; same form. JNOS's convers has no topic command, so it never sends one: topics on the network are set from IRC. Whether the hub takes a `TOPI` from a host is for the first live run. An empty text clearing the topic: assumed. |
| Ordering of `TOPI` from different hosts | Not observed | Our policy: a change replaces the topic only if its (time, host) is later than the last accepted one, kept even when the topic is cleared; a change made here counts as newest. **Unverified** against what other conversd hosts do. |
| `OPER conversd <channel> <name>`, `MODE <channel> +t` | Observed from the hub | We enforce `+t` for topics locally (operators only): our choice. |
| `DEST <node> <n> <software> <hops> <via>` | Observed | `n` changes over time while the hops stay put (2, then 4, then 7 for one node within a minute, 2026-12-22): a measure of delay, not hops. Shown raw. |
| `PING` from the hub, `PONG -1` back | Observed | Verified. |
| Our own users echoed back by the hub | Not observed | Ignored if they come. |
| Line length | Observed (2026-12-22) | The hub sent a 400-character `CMSG` from IRC as one line, so lines longer than 256 bytes come in (we read up to 8,192). JNOS split a 400-character line typed by its user into `CMSG`s of 254 and 146 characters, but shows only about 242 characters of a line it receives: the hub's 400-character line, whole on the wire to JNOS, appeared on the JNOS screen cut after `240--`. The cut is JNOS's, not the hub's; the hub passes lines on as they come, unsplit. So we split text at 200 bytes, leaving room for longer names and channel numbers (where JNOS cuts may move with them: **unverified**). |
| Name collisions (one name at two hosts) | Observed (the same call on the hub's IRC and on JNOS) | Remote users get the nick `name|host` when the name is taken here: our choice. |

Not carried: any command not listed above (logged at debug level). The JNOS
habits seen in the capture, sending `HOST` twice, passing telnet control bytes
inside `CMSG`, and sending empty `CMSG`, are not copied: control characters
are removed and empty messages dropped.
