# Troubleshooting

What to do when Hordwise does not do what you expected. Find the heading that is closest to what you
see.

## Contents

- [The command is not found](#the-command-is-not-found)
- [Nothing is listening on the port](#nothing-is-listening-on-the-port)
- [A name cannot be found](#a-name-cannot-be-found)
- [The answer is Unknown, or something is missing](#a-missing-result-is-not-a-no)
- [A second scan finds less than the first](#a-second-scan-finds-less-than-the-first)
- [A VPN does not answer](#a-vpn-does-not-answer)
- [A machine scan is slow](#a-machine-scan-is-slow)
- [A machine scan says that it may be incomplete](#a-machine-scan-says-that-it-may-be-incomplete)
- [Hordwise will not add to the results file](#hordwise-will-not-add-to-the-results-file)
- [Garbled letters in a file saved from PowerShell](#garbled-letters-in-a-file-saved-from-powershell)
- [Your problem is not here](#your-problem-is-not-here)
- [Next](#next)

## The command is not found

If Hordwise is in the folder you are in, type `./hordwise`, or `.\hordwise.exe` on Windows. To leave
out the `./`, move it to a folder on your `PATH`, such as `/usr/local/bin`.

If only `sudo hordwise` fails, give the whole path, such as `sudo /usr/local/bin/hordwise`.

## Nothing is listening on the port

Hordwise could not connect. Check the port number, and that the service is running. A firewall may
also allow some machines and refuse others: try from another one.

## A name cannot be found

Check the spelling first. The Linux program does not find names that are known only through LDAP, SSSD
or mDNS (`.local`). Scan the IP address instead, and give the name with `--sni NAME`.

## A missing result is not a No

Hordwise finds out what a server does by trying things. Most servers answer plainly, and you can trust
what they say. Some do not, and a result can then be missing or *Unknown*.

| Cause | What to do |
| --- | --- |
| The server wants a particular name, as many web servers do when scanned by address. | Add `--sni NAME`, as the report suggests. |
| It is very slow. Hordwise waits up to 30 seconds for a mail server's greeting, and for a reply if the first one is slow. | Add `--timeout 30s`. |
| It wants a login first, as some VPN servers do on UDP. | Scan its TCP port. |
| It serves one client at a time, as `openssl s_server` does. | Check it another way. |
| The network loses packets (UDP scans). | Scan again. |
| A UDP port is silent, at every address of the name. | It may be closed, or ignoring strangers: the report cannot say which. |

If a server stops answering the offers that decide the post-quantum answer, Hordwise asks once more.
If there is still no reply, the answer is *Unknown*, not *No*.

Before you rely on something being absent:

- read the **problems** list in the full report;
- check it with another client, such as `openssl s_client`, especially for a missing post-quantum
  group;
- scan again after a few minutes.

Two results depend on more than the server:

- TLS 1.3 signature schemes are inferred, as the signature is encrypted.
- Certificates are checked against the authorities that **this** machine trusts. Another machine may
  give a different answer.

A server of a kind [not yet tried](../internals/tested.md) may behave in a new way. Reports of such
servers are welcome.

## A second scan finds less than the first

The server is probably refusing your address for a while, because it connected too often. MySQL,
OpenSSH, strongSwan, VNC servers and some firewalls do this. The report says if the scan stopped
early.

Wait a few minutes, and scan less often. MySQL can go on refusing until an administrator
[clears the block](../reference/service-scans.md#busy-and-cautious-servers).

## A VPN does not answer

Some VPN servers ignore strangers. For OpenVPN, [give the shared key](../guides/scan-a-vpn.md#give-the-key-of-an-openvpn-server).
WireGuard never answers, and cannot be scanned.

## A machine scan is slow

It searches every local disk. Leave out large data folders with `--skip-path`, such as
`--skip-path /srv/share`.

## A machine scan says that it may be incomplete

Run it as root or administrator. Without those rights, Hordwise cannot see every program and setting,
and counts all the software it finds, used or not.

On Windows, it may still say that it could not read some processes. Start it from PowerShell, or add
[`--debug-privilege`](../reference/machine-scans.md#see-what-is-running-on-windows).

## Hordwise will not add to the results file

When you run it as root or administrator, Hordwise does not add to a file that is a link, or that
belongs to someone else. Another user could have put it there to read your results. Choose another
file, such as `--save results.jsonl`.

[Running as root or administrator](../reference/reports.md#running-as-root-or-administrator) has the
exact rules.

## Garbled letters in a file saved from PowerShell

Windows PowerShell 5.1, the one that comes with Windows, saves `> file.json` as UTF-16. Hordwise reads
such a file, but some other tools refuse it, and symbols may be garbled. To avoid both, use `cmd.exe`
or PowerShell 7.

The results file is always UTF-8. New results cannot be added to one that was saved as UTF-16.

## Your problem is not here

[Report it on GitHub](https://github.com/hordwise/hordwise/issues/new/choose). Anyone can read what you
write there. Replace the names and addresses of your systems first, and do not attach a whole report.

If the problem affects security, follow the [security policy](../../SECURITY.md) instead. That includes
an answer that says something is ready when it is not.

## Next

- [Busy and cautious servers](../reference/service-scans.md#busy-and-cautious-servers): what
  particular products do.
- [Limits of a machine scan](../reference/machine-scans.md#limits): what `hordwise host` cannot see.
