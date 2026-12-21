# Sources: ferrite-convers

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`. No
convers or JNOS source was read. The host protocol comes only from a capture
of a live link between JNOS and a convers hub (kept private, outside the
repo), so most of it is **unverified** beyond what that capture showed.

| Item | Source | Status |
|---|---|---|
| Framing: `/ 0xFF 0x80` before each host line; LF or CR LF endings; `*` lines as text for people | Observed | Verified against the capture. We send CR LF, as JNOS did. |
| `HOST <name> <software> <flags>` first, then `USER` lines for local users in channels | Observed (JNOS's side) | We send flags `up`, as JNOS did. What hub flags such as `Aadmpunfi` mean: unknown. |
| The hub's state dump after `HOST`: `DEST`, `USER`, `OPER`, `MODE`, `TOPI` | Observed | Parsed. |
| `USER <name> <host> <time> <old> <new> [text]`, -1 for no channel | Observed both ways | Join, leave, and switch seen. The `~` some hosts put before the text: meaning unknown, shown as is. |
| `CMSG <name> <channel> <text>` | Observed both ways | Verified. |
| `UMSG <from>[:<nick>] <to> <text>` | Observed from the hub only | Sending: **unverified**; we use the same form. |
| `TOPI <name> <host> <time> <channel> <text>` | Observed from the hub only | Sending: **unverified**; same form. An empty text clearing the topic: assumed. |
| Ordering of `TOPI` from different hosts | Not observed | Our policy: a change replaces the topic only if its (time, host) is later than the last accepted one, kept even when the topic is cleared; a change made here counts as newest. **Unverified** against what other conversd hosts do. |
| `OPER conversd <channel> <name>`, `MODE <channel> +t` | Observed from the hub | We enforce `+t` for topics locally (operators only): our choice. |
| `DEST <node> <n> <software> <hops> <via>` | Observed | `n` changes over time (round-trip time?); shown raw. |
| `PING` from the hub, `PONG -1` back | Observed | Verified. |
| Our own users echoed back by the hub | Not observed | Ignored if they come. |
| Line length | Not observed | We split text at 256 bytes: **unverified** limit. |
| Name collisions (one name at two hosts) | Observed (the same call on the hub's IRC and on JNOS) | Remote users get the nick `name|host` when the name is taken here: our choice. |

Not carried: any command not listed above (logged at debug level). The JNOS
habits seen in the capture, sending `HOST` twice, passing telnet control bytes
inside `CMSG`, and sending empty `CMSG`, are not copied: control characters
are removed and empty messages dropped.
