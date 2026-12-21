# Sources: ferrite-netrom

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`.

| Item | Source | Status |
|---|---|---|
| NODES broadcast (UI to `NODES`, PID CF, 0xFF signature, alias, 21-byte entries) | Published NET/ROM protocol documentation and later public write-ups | **Verified 2026-12-20** against a capture of a live JNOS link (28 frames, both directions). The JNOS station's own broadcasts re-encode byte for byte; every frame has a valid FCS and decodes. Some entries relayed from other nodes set the extension bit or omit the reserved bits in SSID octets. The decoder ignores those bits. The test is `tests/private_capture.rs`, run against a private capture. |
| NODES poll (0xFE signature and the sender's alias, no entries): asks neighbors to broadcast now | Observed on the wire: a second capture of the live JNOS link (2026-12-21, 9.5 hours, 3,635 frames) | **Verified 2026-12-21.** The JNOS neighbor polls at startup and every 721 s; the local JNOS answers each poll with its full broadcast within 60 ms, besides its own broadcast every 901 s. ferrite answers configured neighbors' polls, at most once a minute, without aging its table. Every frame in that capture, including 492 L4 packets over 12 circuits, re-encodes byte for byte. |
| L4 disconnects | Same capture | When both ends send Disconnect Request at once, the two JNOS nodes each retry theirs for minutes without acknowledging the other's. ferrite acknowledges every Disconnect Request, in any state. |
| L3 header (origin, destination, TTL) and L4 header (index, ID, TX/RX sequence, opcode and flags) | Same | Same |
| L4 opcodes 1-6 and the choke, NAK, and more-follows flags; Connect Ack carrying the acceptor's index and ID | Same | Same |
| Connect Request payload (window, user, originating node; trailing bytes ignored) | Same; the tolerance covers implementations that append a timeout | **Seen 2026-12-21:** JNOS appends two bytes (`2D 00`) after the node call, and its Connect Ack carries two bytes (`0A 0A`) where the window is one. Both parse; ferrite sends the plain forms. |
| Derived quality `(advertised x port quality + 128) / 256`, minimum quality, obsolescence, split horizon | Published NET/ROM routing descriptions; the author's settings (port quality 203, minimum 160) | **Verified 2026-12-20** against JNOS's own node table. For the partner's captured broadcast, ferrite keeps exactly the nodes JNOS kept: advertised 202/203, giving 160/161, survive; 201 and below are dropped. JNOS's other entries weren't in the captured frames. |
| JNOS's `netrom g8bpq on` compatibility mode | Not modeled | Needs the capture to know what it changes on the wire |
| Closing a circuit; L4 timers | Our design, after the second review (F20–F22) | `close` is graceful: queued data is sent and acknowledged before the Disconnect Request (`abort` disconnects at once). Only acknowledgement progress restarts the data timer; while disconnecting, the disconnect owns the timer. |
| Packet size vs AX.25 `paclen` | A 20-byte header plus up to 236 bytes of data | With `[netrom]` set, every `[[axip]]` port needs `paclen` of at least 256; a smaller one is refused at startup (F25). |
