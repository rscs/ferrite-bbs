# Sources: ferrite-aprs

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`.

| Item | Source |
|---|---|
| Position report `!DDMM.mmN/DDDMM.mmW` + symbol, status report `>` | APRS Protocol Reference 1.0.1, chapters 6, 8, 16 |
| Position ambiguity (blanking trailing digits) | APRS Protocol Reference 1.0.1, chapter 6 |
| Login line `user CALL pass N vers NAME VER filter F`, `# logresp`, `TCPIP*` path | APRS-IS documentation (aprs-is.net) |
| Tocall `APZFER` | APZxxx is the experimental-software range in the APRS tocall registry |
