# Sources: ferrite-fwd

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`.

| Item | Source | Status |
|---|---|---|
| SID format `[NAME-VERSION-FLAGS]` and flag letters (B, F, H, M, $) | F6FBB forwarding protocol documentation | Parsing is tested against common SIDs |
| MBL/RLI ASCII forwarding: `S<type> to @ at < from $bid`, OK/NO, subject, body, `/EX` or Ctrl-Z, `F>` turnaround, `*** Done` | MBL/RLI and F6FBB forwarding conventions | **Unverified against stock JNOS.** Tested between two ferrite-bbs stations over telnet. Prompt placement, NO wording, and turnaround details must be checked against the live-link capture. Stray prompts are tolerated on purpose. |
| R: line format `R:yymmdd/hhmmz @:CALL.HIER $:BID` | Observed in the author's JNOS spool | |
| Declining bulletins without a BID; BID duplicate check; loop hold on the station's own R: line; age hold (`holdold`) | Behavior described in the design (JNOS `bulletin check`, `loophold`, `holdold`) | Decisions are tested; JNOS's exact wire responses are unverified |
| FBB B1/B2 compressed forwarding and LZHUF | Not implemented | Deferred until a capture or the reference peer can verify it. The SID doesn't advertise B or F, so peers fall back to ASCII. |
