# Sources: ferrite-netrom

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`.

| Item | Source | Status |
|---|---|---|
| NODES broadcast (UI to `NODES`, PID CF, 0xFF signature, alias, 21-byte entries) | Published NET/ROM protocol documentation and later public write-ups | **Verified 2026-12-20** against a capture of a live JNOS link (28 frames, both directions). The JNOS station's own broadcasts re-encode byte for byte; every frame has a valid FCS and decodes. Some entries relayed from other nodes set the extension bit or omit the reserved bits in SSID octets. The decoder ignores those bits. The test is `tests/private_capture.rs`, run against a private capture. |
| L3 header (origin, destination, TTL) and L4 header (index, ID, TX/RX sequence, opcode and flags) | Same | Same |
| L4 opcodes 1-6 and the choke, NAK, and more-follows flags; Connect Ack carrying the acceptor's index and ID | Same | Same |
| Connect Request payload (window, user, originating node; trailing bytes ignored) | Same; the tolerance covers implementations that append a timeout | |
| Derived quality `(advertised x port quality + 128) / 256`, minimum quality, obsolescence, split horizon | Published NET/ROM routing descriptions; the author's settings (port quality 203, minimum 160) | **Verified 2026-12-20** against JNOS's own node table. For the partner's captured broadcast, ferrite keeps exactly the nodes JNOS kept: advertised 202/203, giving 160/161, survive; 201 and below are dropped. JNOS's other entries weren't in the captured frames. |
| JNOS's `netrom g8bpq on` compatibility mode | Not modeled | Needs the capture to know what it changes on the wire |
