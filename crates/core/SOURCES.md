# Sources: ferrite-core

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`.

| Item | Source | Status |
|---|---|---|
| Callsign length (6) and SSID range (0-15) | AX.25 Link Access Protocol v2.2 (TAPR), section 3.12, address field encoding | Written from the author's knowledge of the spec. Verify against the TAPR document. |
| BID/MID maximum length (12) | F6FBB forwarding protocol documentation | Written from the author's knowledge of the spec. Verify against the FBB document. |
| Message types P, B, T | MBL/RLI and FBB user conventions (`SP`, `SB`, `ST`) | Common usage. |
| Hierarchical addresses (`call@bbs.#region.state.country.continent`) | Common packet hierarchical addressing convention | **Partly verified (2026-12-20).** Sender and recipient addresses in the author's station's spool (1,127 messages) were tallied. That showed the two-letter continent codes (row 8), added `ury`, `rus`, and `ukr`, and showed bulletins typed P (rows 11 and 12). The full corpus check is in M3. |
| NTS addresses: `zip@NTSxx` (US state or Canadian province), `call@-xxx` abroad (three-letter ISO country code), and `CROxx@NTSxx` / `CROxxx@-xxx` for certified radiograms (precedence C), routed by the part before the `@` | Radio Relay International, "Addressing Traffic to Certified Radio Operators" (approved May 1, 2024); RRI White Paper RRI-002, *RRI Digital Operation Guide* (Rev. 1, February 2017), sections 3.1 and 5.2 | **Checked 2026-12-21** against both documents. CRO addresses are for certified traffic only: Emergency, Priority, and Welfare keep their ZIP address and are marked in the subject (town line) flags. A city before `@-xxx` isn't in the documents, but classifies the same way. The author's spool (M3) files unchanged. |
| Classifier decision table | Original to this project (see `src/address.rs`); review item A1-2 | Unit-tested. Not yet run against real messages. |
