# Security

vlk reads untrusted executables, so a crash, hang or unbounded memory use on a crafted input is a
bug worth reporting, and one that runs code or reads or writes files outside what was asked is a
vulnerability.

Report a vulnerability privately through
[GitHub's private reporting](https://github.com/yutljp/vlk/security/advisories/new) rather than in
a public issue. Include the input that shows it, or how to make one, and the command you ran.

Fixes go to the latest release.
