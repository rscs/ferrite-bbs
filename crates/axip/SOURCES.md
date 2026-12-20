# Sources: ferrite-axip

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`.

| Item | Source | Status |
|---|---|---|
| AX.25 frames in IP datagrams, protocol 93 | RFC 1226 | Raw-socket send and receive are tested on Linux in a network namespace |
| FCS carried with the frame | RFC 1226, and the design's note that JNOS appends the checksum | **Unverified** against JNOS's exact framing until the AXIP capture |
| AXUDP (the same frame and FCS in UDP) | Common AXUDP practice (BPQ and JNOS AXUDP ports) | |
| Raw IPv4 sockets delivering the IP header, located by IHL | Linux `raw(7)` | |
