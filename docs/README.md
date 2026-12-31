# Hordwise

Hordwise is an application that shows which of your systems are [post-quantum ready](https://en.wikipedia.org/wiki/Post-quantum_cryptography), and which are not.

To scan a website, for example, type:

```sh
./hordwise example.com 443
```

On Windows, type `.\hordwise.exe` in place of `./hordwise`.

This returns something like:

```text
example.com port 443, TLS
  Key establishment: PQ with fallback (X25519MLKEM768; also accepts classical key establishment)
  Authentication:    Classical
  PQ readiness:      Ready
```

Hordwise is a single executable file with nothing to install. It does not change the systems it scans: the only files it writes are its results (`hordwise.jsonl`, in the folder you run it from) and any report you save.

## Start here

| Page | What you do there |
| --- | --- |
| [Install](start/install.md) | Download Hordwise and check the file. |
| [Your first scan](start/first-scan.md) | Scan a service and a machine, and make a report. |
| [Understand the results](start/results.md) | What the answers mean, and what to do about them. |

## Guides

| What you want to do | Read |
| --- | --- |
| Scan a list of services, or find them with nmap. | [Scan many services](guides/scan-many-services.md) |
| See which software makes a service "not ready". | [Scan your machines](guides/scan-machines.md) |
| Check an IPsec, SSL or OpenVPN server. | [Scan a VPN](guides/scan-a-vpn.md) |
| Find out what browsers and other clients offer. | [Check your clients](guides/check-clients.md) |
| Send results to a colleague, manager or auditor. | [Share a report](guides/share-reports.md) |
| List all your cryptography, as a CBOM. | [Make an inventory](guides/make-an-inventory.md) |
| Judge by stricter rules, or your own. | [Choose or write a policy](guides/choose-a-policy.md) |
| Run Hordwise as a scheduled job. | [Use Hordwise in a script](guides/use-in-scripts.md) |

## Help

If a scan finds less than you expected, see [Troubleshooting](help/troubleshooting.md).

## Reference

To look up an option, a protocol or a detail of a report, see the [reference pages](reference/README.md).

## Behind the scenes

| Page | What it covers |
| --- | --- |
| [How Hordwise works](internals/overview.md) | The design, for the curious and for contributors. |
| [What has been tested](internals/tested.md) | The products Hordwise has been tried against. |

## Next

- [Install Hordwise](start/install.md): it takes a minute or two.
