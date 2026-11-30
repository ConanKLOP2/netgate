# Security policy

netgate runs with administrator rights and manipulates the Windows Filtering Platform, so security reports matter.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use GitHub's private reporting: Security tab of this
repository, "Report a vulnerability" (the maintainer must keep *Private vulnerability reporting* enabled under
Settings > Code security; if the button is missing it is switched off). If it is unavailable, open an issue that only
says you have a security report (no details, no exploit) and the maintainer will arrange a private channel.

Supported versions: only the latest tagged release and `master`.

Include: affected version or commit, what an attacker needs (local user, admin, remote), steps to reproduce, impact.
This is a hobby-scale project: expect an answer in days, not hours, and no bounty.

## Scope

In scope: privilege escalation through the service or the named pipe, a way to make netgate touch filters or files that are
not its own, path validation bypasses, config tampering, an installer or uninstaller that deletes the wrong thing.

Known and documented, not vulnerabilities: path-based rules can be bypassed by renaming or replacing the executable;
a Windows Firewall block from another sublayer can still override our permits; release binaries are not code-signed yet.

## Design promises

Never opens a TCP port; the pipe accepts only SYSTEM and Administrators and rejects remote clients; every filter belongs
to netgate's own provider; the panic button removes all of ours; no shell is ever spawned with user input. See
`docs/DESIGN.md` and `AGENTS.md`.
