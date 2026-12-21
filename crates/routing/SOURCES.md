# Sources: ferrite-routing

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`.

| Item | Source | Status |
|---|---|---|
| Rule model, section order, holds | Original to this project; design review items A1-1 to A1-4 | Unit-tested |
| JNOS `rewrite` format (`pattern replacement [r]`, `to:from` sender patterns, `$n` captures, `refuse`) | Observed in the author's JNOS 2.0 files, plus JNOS user documentation | **Partly verified.** Every message in the author's spool (1,127) files where JNOS filed it under the translated rules. Sender-rule matching (the part after `:` is compared with the sender's user part, or with the whole address if it contains `@`) is an assumption, because no message in the spool exercised it. |
| JNOS `alias` format (`name target...`, `!ng!` gateway targets) | Observed files | Gateway targets are recognized and skipped |
| JNOS `forward.bbs` format (`---` blocks, `CALL hhhh`, connect line, mailbox list) | Observed files | The area-or-queue split is inferred from which entries are existing areas |
| Glob semantics (`*` crosses `@` and `.`, case-insensitive) | Observed behavior of the author's rules, e.g. `q2xyz*` matching `q2xyz@...` | Matches the corpus replay |
| Forward sets | Original. The spool doesn't record where JNOS forwarded each message | **Unverified** against JNOS until the forwarding captures and reference peer (M6) |
| A sender rule's place in the file: it competes with destination rules in file order, first match wins | Our reading of "the first matching line wins" | **Unverified** against a reference station. No message in the spool depends on it. |
| A queue listed for several partners in `forward.bbs` goes to each of them | Our reading of `forward.bbs` (each block lists what that partner gets) | **Unverified** |
| An alias loop longer than a name naming itself (`team -> group -> team`) fails to route; `all all` files in `all` | Original: a loop is a configuration error | Our choice |
| Which rewrites are built in (dropped on translation): only `*@host $1 r`, `*%*@host $1@$2 r`, a sender rule for this station's `mailer-daemon`/`postmaster`, and `CALL-* CALL r` | Original | The spool still replays exactly with the narrower set |

