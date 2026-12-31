# Troubleshooting

What to do when a scan finds less than you expected, or nothing at all.

## A missing result is not a "no"

Hordwise finds out what a server does by trying things. Most servers answer plainly, and you can trust what they say. Some do not, and a result can then be missing.

| Cause | What to do |
| --- | --- |
| The server wants a particular name, as many web servers do when scanned by address | add `--sni NAME`, as the report suggests |
| It is very slow (Hordwise waits up to 30 seconds for a slow reply) | add `--timeout 30s` |
| It wants a login first, as some VPN servers do on UDP | scan its TCP port |
| It refuses clients that keep connecting (MySQL, OpenSSH, strongSwan, VNC) | wait a few minutes, and scan less often |
| It serves one client at a time, as `openssl s_server` does | check it another way |
| The network loses packets (UDP scans) | scan again |
| A UDP port is silent, at every address of the name | it may be closed, or ignoring strangers: the report cannot say which |

If a server stops answering the offers that decide the post-quantum answer,
Hordwise asks once more. Still nothing, and the answer is "unknown", not
"no".

If the server no longer answers or accepts any connection, as when a firewall has blocked
your address, Hordwise stops there, and the report says that it stopped early.

Before you rely on something being absent:

- read the report's **problems** list;
- check it with another client, such as `openssl s_client`, especially for a
  missing post-quantum group;
- scan again after a few minutes.

There are two more limits: TLS 1.3 signature schemes are inferred, as the signature is
encrypted, and certificates are checked against **this** machine's trusted
authorities. Another machine may see a different result. A server of a kind
[not yet tried](../TESTED.md) may behave in a new way; reports of such servers are
welcome.

## A name cannot be found

The Linux program does not find names that are known only through LDAP, SSSD or mDNS (`.local`). Scan
the IP address instead, and give the name with `--sni NAME`.

## Garbled letters in a file saved from PowerShell

Windows PowerShell 5.1, the one that comes with Windows, saves `> file.json` as UTF-16. Hordwise reads
such a file, but some other tools refuse it, and symbols may be garbled. To avoid both, use `cmd.exe`
or PowerShell 7.

The results file is always UTF-8. New results cannot be added to one that was saved as UTF-16.

## Keep your reports private

Keep reports and results files private, and share them with care. They name your systems
and say where each is weak, which would help an attacker as much as it helps you.

## Next

- [Busy and cautious servers](../SERVERS.md#busy-and-cautious-servers): what particular products do.
- [Limits of a machine scan](../HOST.md#limits): what `hordwise host` cannot see.
