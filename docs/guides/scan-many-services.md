# Scan many services

This page helps you scan all your services in one go, and see at a glance which need attention. You
need a list of them, which you can write yourself or make with `nmap`.

## Quick start

Put each service on a line of a text file, with its host and port:

```text
www.example.com 443
old.example.com 443
mail.example.com 25
```

Then scan the list:

```sh
hordwise scan --targets services.txt
```

Each service has one line, as soon as its scan finishes:

```text
Scanning 3 targets, up to 4 at a time...
error: could not scan mail.example.com port 25. Nothing is listening on this port, or a firewall is refusing connections to it.
old.example.com port 443, TLS: key establishment "No PQ", PQ readiness "Key establishment not ready"
www.example.com port 443, TLS: key establishment "PQ with fallback", PQ readiness "Ready"
Finished: 2 scanned, 1 failed.
```

One failure does not stop the rest. [Understand the results](../start/results.md) explains the
answers.

## See them side by side

The results are saved as they arrive. Make a web page that compares them, with those that most need
attention first:

```sh
hordwise report --format html
```

The page also lists the services that could not be scanned, so that none is forgotten.

## Add settings for one service

Some services need a hint. Add it to the end of the line:

```text
# Lines that start with # are ignored
192.0.2.10 443 sni=www.example.com
mail.example.com 2525 protocol=smtp
slow.example.com 443 timeout=30s
```

| Setting | When you need it |
| --- | --- |
| `sni=NAME` | You scan a web server by its address, and it wants to know which site you mean. |
| `protocol=NAME` | The service is on an unusual port, and Hordwise does not recognise it. |
| `timeout=TIME` | The service is slow to answer. |

There are [a few more](../reference/service-scans.md#from-a-list), such as one for OpenVPN keys.

## Make the list with nmap

If you do not know what is running, [nmap](https://nmap.org) can find it. Search only networks you
are allowed to:

```sh
nmap -p 22,443,993,3389 -oX scan.xml 192.0.2.0/24
```

Turn what it found into a list. Nothing is scanned yet:

```sh
hordwise nmap-to-list scan.xml > services.txt
```

**Read the list before you scan it.** A scan can disturb printers, and industrial or medical
equipment. Hordwise leaves out the ports they usually use, but it cannot recognise them all:

```text
192.0.2.10 443   # nmap's name for it: https
192.0.2.10 22
# 192.0.2.7 9100   # LEFT OUT: often a printer, which may print what a scan sends
```

Delete or comment (`#`) any line you do not want, and then scan the list as before.

## Scan again later

Run the same command whenever something changes. New results are added to `hordwise.jsonl`, and
reports use the newest one for each service.

Leave a few minutes between scans of the same service. Some, especially MySQL, block an address that
[connects too often](../reference/service-scans.md#busy-and-cautious-servers).

## Next

- [Scan your machines](scan-machines.md): find out which software makes a service *not ready*.
- [Share a report](share-reports.md): send the results to someone else.
- [Scanning services](../reference/service-scans.md): every setting, protocol and special case.
