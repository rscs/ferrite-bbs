# Sources: ferrite-telnet

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`.

| Item | Source |
|---|---|
| Commands, option negotiation, IAC escaping, CR LF / CR NUL | RFC 854 (Telnet Protocol Specification), RFC 855 (Option Specifications) |
| Echo option | RFC 857 |
| Suppress Go Ahead | RFC 858 |
| Negotiation-loop avoidance (answer only state changes) | RFC 854, "General Considerations" |
