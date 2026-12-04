# Security

## Reporting

Report vulnerabilities privately through
[GitHub's private reporting](https://github.com/yutljp/vlk/security/advisories/new), not in a public
issue. Include the input and the command that show the problem.

Only the latest release is supported.

## Scope

vlk is meant to read untrusted executables. These are vulnerabilities:

- Code in the input running on the host, including escaping emulation or symbolic execution.
- Reading or writing host files, or reaching the network, beyond what the command or MCP request
  asked for.
- Memory corruption.

A panic, hang or excessive memory use on a crafted input is a bug, not a vulnerability: report it
as a public issue.
