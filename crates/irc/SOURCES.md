# Sources: ferrite-irc

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`.

| Item | Source | Status |
|---|---|---|
| Message syntax, registration (`PASS`, `NICK`, `USER`), `JOIN`, `PART`, `PRIVMSG`, `NOTICE`, `TOPIC`, `NAMES`, `LIST`, `WHO`, `WHOIS`, `MODE`, `AWAY`, `ISON`, `USERHOST`, `PING`/`PONG`, `QUIT`, numerics | RFC 1459, RFC 2812, and the Modern IRC Client Protocol document (modern.ircdocs.horse) | Tested with a scripted client. |
| Capability negotiation, `CAP LS 302` values | IRCv3 Capability Negotiation | |
| `sasl` (PLAIN only) and numerics 900 to 908 | IRCv3 SASL 3.1/3.2; RFC 4616 for PLAIN | |
| `server-time` | IRCv3 server-time | Millisecond UTC timestamps. |
| `echo-message`, `multi-prefix` | IRCv3 | Only one prefix (`@`) exists, so multi-prefix changes nothing. |
| Message tags from clients | IRCv3 Message Tags | Read past and ignored. |
| CTCP `ACTION` | The CTCP convention | Carried to convers as `* nick text`: our choice. Other CTCP is dropped. |
| `PASS login:password` | Common bouncer convention | `PASS password` uses the nick as the login. |

Channels are only convers channels (`#0` to `#32767`, no leading zeros).
Channel modes come from the convers network and can't be set from IRC.
