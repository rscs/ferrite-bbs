# Sources: ferrite-axip

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`.

| Item | Source | Status |
|---|---|---|
| AX.25 frames in IP datagrams, protocol 93 | RFC 1226 | Raw-socket send and receive are tested on Linux in a network namespace |
| FCS carried with the frame | RFC 1226, and the design's note that JNOS appends the checksum | **Checked 2026-12-22**: stock JNOS 2.0r-rc and ferrite take each other's frames over raw AXIP, in an isolated test pair on one host (a network namespace each, no route out) |
| The address JNOS's AXIP comes from | Observed in the same test pair | JNOS sends and listens for AXIP at its own IP stack's address, the far end of its `tun` interface, not at the host's. A ferrite `[[axip]]` port's `peer` is that address; frames from the host's address are dropped as not from the peer. |
| AXUDP (the same frame and FCS in UDP) | Common AXUDP practice (BPQ and JNOS AXUDP ports) | |
| Raw IPv4 sockets delivering the IP header, located by IHL | Linux `raw(7)` | |
