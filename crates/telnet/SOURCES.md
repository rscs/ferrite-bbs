# Sources: ferrite-telnet

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`.

| Item | Source |
|---|---|
| Commands, option negotiation, IAC escaping, CR LF / CR NUL | RFC 854 (Telnet Protocol Specification), RFC 855 (Option Specifications) |
| Echo option | RFC 857 |
| Character mode after login: WILL ECHO and WILL SUPPRESS-GO-AHEAD together, echo only after the client's DO ECHO, ` ` to erase on screen | RFC 857, RFC 858; the usual server practice. Checked 2026-12-22 against a JNOS forwarding login (which gets none of it) |
| Suppress Go Ahead | RFC 858 |
| Negotiation-loop avoidance (answer only state changes); a DONT ECHO that answers our WONT ECHO isn't taken as refusing a WILL ECHO sent since | RFC 854, "General Considerations"; the second is the race RFC 1143 describes |
