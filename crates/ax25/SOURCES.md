# Sources: ferrite-ax25

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`.

| Item | Source | Status |
|---|---|---|
| Address field encoding (shifted characters, SSID octet, C/H and extension bits) | AX.25 Link Access Protocol v2.2 (TAPR), section 3.12 | Written from the author's knowledge of the spec; verify against the TAPR document |
| Control field, modulo 8 (I, S: RR/RNR/REJ/SREJ, U: SABM/SABME/DISC/DM/UA/FRMR/UI/XID/TEST) | AX.25 v2.2, section 4.3 | Same |
| PIDs F0 (no layer 3) and CF (NET/ROM) | AX.25 v2.2, section 3.4 | |
| Frame check sequence (CRC-16, reflected 0x8408, preset ones, complemented) | AX.25 v2.2, section 3.8; HDLC | Matches the standard CRC-16/X-25 check value |
| Connected mode: sequence numbers, window, T1, N2, REJ, DISC/DM/UA | AX.25 v2.2, sections 4 and 6 (v2.0 behavior) | Simplified (see `link.rs`). **Unverified** against JNOS on the live link: window, paclen, and timer values must come from the author's `ax25` settings and the AXIP capture. |
| Receiving out of sequence: frames ahead of sequence are held and REJ waits 100 ms for the missing one; resent frames already delivered get RR, not REJ | A local receiver choice; the peer sees only standard v2.0 frames (a cumulative N(R) is always valid) | **Checked 2026-12-21** against a 9.5-hour capture of the live JNOS link. The neighbor's frames often arrive reordered within a burst (all in the same microsecond), and nothing was lost. JNOS answered with 46 REJs, and each made the neighbor resend its window, which arrived reordered again. Fed the neighbor's frames at their real times, ferrite's receiver sends no REJ, delivers every packet, and passes each NET/ROM circuit's data up in order (`netrom/tests/private_capture.rs`). |
