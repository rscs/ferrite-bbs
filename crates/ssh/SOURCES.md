# Sources: ferrite-ssh

This crate is written clean-room. See the clean-room rules in `CLAUDE.md`.

| Item | Source | Status |
|---|---|---|
| SSH transport, authentication, and connection protocols | RFC 4251, RFC 4252, RFC 4253, RFC 4254; implemented by `russh` (Apache-2.0) with `ring` | |
| Ed25519 host and user keys | RFC 8709; OpenSSH key formats through `ssh-key` (Apache-2.0 OR MIT) | RSA and ECDSA user keys aren't accepted: the RSA crate carries an open timing advisory. |
| pty line editing (echo, backspace, Ctrl-U, Ctrl-C, Ctrl-D, ignoring escape sequences) | Terminal conventions (ECMA-48 for the escape sequence shape) | |
| Fingerprints (`SHA256:...`) | OpenSSH's format, through `ssh-key` | |

Tested with russh's client in `crates/daemon/tests/ssh.rs`, and by hand with
the OpenSSH client (`C:\Temp\ferrite-scripts\e2e-ssh.sh`, outside the repo):
curve25519-sha256, ssh-ed25519, chacha20-poly1305.
