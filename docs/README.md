# Hordwise

Hordwise shows which of your systems are ready for post-quantum cryptography, and which are not. It
is one program file with nothing to install, and it changes nothing on the systems it scans.

```sh
hordwise example.com 443
```

```text
example.com port 443, TLS
  Key establishment: PQ with fallback (X25519MLKEM768; also accepts classical key establishment)
  Authentication:    Classical
  PQ readiness:      Ready
```

## Start here

| Page | What you do there |
| --- | --- |
| [Install](start/install.md) | download Hordwise and check the file |
| [Your first scan](start/first-scan.md) | scan a service and a machine, and make a report |
| [Understand the results](start/results.md) | what the answers mean, and what to do about them |

## Guides

| To | Read |
| --- | --- |
| scan services, one or many | [Scanning services](SERVERS.md) |
| scan the machine you are on | [Scanning this machine](HOST.md) |
| check what your clients offer | [Listening mode](LISTENING.md) |
| make reports and keep results | [Reports and results](REPORTS.md), [Web pages and Markdown](WEB-REPORTS.md) |
| make an inventory of your cryptography | [The CBOM](CBOM.md) |
| judge by a stricter policy, or your own | [Security policies](POLICIES.md) |
| use the results in a script | [JSON reports in scripts](SCRIPTS.md) |

## Help

If a scan finds less than you expected, see [Troubleshooting](help/troubleshooting.md).

## Reference

| Page | What it lists |
| --- | --- |
| [Commands and options](reference/commands.md) | everything you can type |
| [Supported protocols](PROTOCOLS.md) | what can be scanned |
| [The results file](SCHEMA.md) | every field of the JSON |

## Behind the scenes

| Page | What it covers |
| --- | --- |
| [How Hordwise works](INTERNALS.md) | the design, for the curious and for contributors |
| [What has been tested](TESTED.md) | the products Hordwise has been tried against |

## Next

- [Install Hordwise](start/install.md): it takes a minute or two.
