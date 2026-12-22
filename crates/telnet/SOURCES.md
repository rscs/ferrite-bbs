# Sources: ferrite-telnet

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`.

| Item | Source |
|---|---|
| Commands, option negotiation, IAC escaping, CR LF / CR NUL | RFC 854 (Telnet Protocol Specification), RFC 855 (Option Specifications) |
| Echo option | RFC 857 |
| Character mode after login: WILL ECHO and WILL SUPPRESS-GO-AHEAD together, echo only after the client's DO ECHO, ` ` to erase on screen | RFC 857, RFC 858; the usual server practice. Checked 2026-12-22 against a JNOS forwarding login (which gets none of it) |
| Suppress Go Ahead | RFC 858 |
| Negotiation-loop avoidance (answer only state changes); a DONT ECHO that answers our WONT ECHO isn't taken as refusing a WILL ECHO sent since | RFC 854, "General Considerations"; the second is the race RFC 1143 describes |
| Binary for B1 with FBB (`allow_binary`): data with every 0xFF doubled, nothing else changed (bare CRs, no CR NUL), no BINARY option (RFC 856) negotiated | Observed 2026-12-22: LinFBB 7.0.15 sending B1 over its telnet port to a test receiver (10 blocks; with IAC IAC undoubled every block checksum matched, and nothing else needed undoing; FBB answered no option negotiation). | **Checked 2026-12-22** against LinFBB 7.0.15 over telnet, both ways, 4 KB bulletins whose compressed form holds 0xFF: each arrived intact. Not checked against LinFBB 7.04. JNOS 2.0r-rc carries B1 over telnet unescaped, so it and FBB can't run B1 to each other there. |
| Plain TCP (`RawTerminal`) | No telnet at all: bytes as sent | Calling LinBPQ's FBB port: **checked 2026-12-22** against LinBPQ 6.0.26.1 (ferrite calling, B1). Called on `[telnet] listen_raw`: checked ferrite to ferrite (a test); a LinBPQ or FBB station calling it is **unverified**. LinFBB's telnet port is not plain: 0xFF there is a telnet command. |
