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
| scan a list of services, or find them with nmap | [Scan many services](guides/scan-many-services.md) |
| see which software makes a service "not ready" | [Scan your machines](guides/scan-machines.md) |
| check an IPsec, SSL or OpenVPN server | [Scan a VPN](guides/scan-a-vpn.md) |
| find out what browsers and other clients offer | [Check your clients](guides/check-clients.md) |
| send results to a colleague, manager or auditor | [Share a report](guides/share-reports.md) |
| list all your cryptography, as a CBOM | [Make an inventory](guides/make-an-inventory.md) |
| judge by stricter rules, or your own | [Choose or write a policy](guides/choose-a-policy.md) |
| run Hordwise as a scheduled job | [Use Hordwise in a script](guides/use-in-scripts.md) |

## Help

If a scan finds less than you expected, see [Troubleshooting](help/troubleshooting.md).

## Reference

To look up an option, a protocol or a detail of a report, see the [reference pages](reference/README.md).

## Behind the scenes

| Page | What it covers |
| --- | --- |
| [How Hordwise works](internals/overview.md) | the design, for the curious and for contributors |
| [What has been tested](internals/tested.md) | the products Hordwise has been tried against |

## Next

- [Install Hordwise](start/install.md): it takes a minute or two.
