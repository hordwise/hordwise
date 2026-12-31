# Commands and options

Every command and option of Hordwise, to look things up in. If you are new to it, start with
[your first scan](../start/first-scan.md).

## Contents

- [Commands](#commands)
- [Options for scanning a service](#options-for-scanning-a-service)
- [Options for results and reports](#options-for-results-and-reports)
- [Tab completion](#tab-completion)
- [Exit codes](#exit-codes)
- [Next](#next)

## Commands

Hordwise has a command for each job, and each command has its own options.

| Command | What it does |
| --- | --- |
| `hordwise host` | scan the machine Hordwise runs on ([guide](machine-scans.md)) |
| `hordwise scan HOST PORT` | [scan a service](service-scans.md), or a list of them |
| `hordwise HOST PORT` | the same as `hordwise scan HOST PORT` |
| `hordwise listen ADDRESS:PORT` | [wait for clients](listening.md) and report what they offer |
| `hordwise report [FILE]` | [report on saved results](reports.md) (`hordwise.jsonl` if no file is given) |
| `hordwise policy write` | print the built-in [policy](policies.md) |
| `hordwise policy check POLICY FILE` | list the rules of your policy that have no effect |
| `hordwise nmap-to-list FILE` | turn [nmap's output](service-scans.md#from-nmap) into a list of targets |
| `hordwise version` | print the version |
| `hordwise licences` | print the licences of Hordwise and the libraries in it |

Add `--help` to any command to see its options, as in `hordwise scan --help`.
Options start with two dashes, and may go before or after the host and port.
`-h`, for help, is the only one-letter form.

## Options for scanning a service

| Option | What it does |
| --- | --- |
| `--targets FILE` | scan every target in a list; `-` reads standard input |
| `--parallel N` | with `--targets`: how many at once (default 4) |
| `--protocol NAME` | the [protocol](service-scans.md#protocols) (default `auto`) |
| `--sni NAME` | TLS: the server name to send and to look for in the certificate, and the domain for XMPP |
| `--timeout TIME` | how long to wait for each reply (default `5s`) |
| `--redirect-check MODE` | make the [redirect request](service-scans.md#https-redirects): `auto` (default), `on` or `off` |
| `--follow-redirects` | also scan where the server redirects, within its domain |
| `--quic-check MODE` | scan an advertised [HTTP/3](service-scans.md#http3) service: `on` (default) or `off` |
| `--openvpn-key FILE` | an OpenVPN server's `tls-auth` or `tls-crypt` key, or for `tls-crypt-v2` a client's key or the server's |

The pages on [listening](listening.md#reference) and on
[scanning a machine](machine-scans.md#reference) list those commands' options.

## Options for results and reports

| Option | What it does | Commands |
| --- | --- | --- |
| `--full` | print the full report, not only the summary; with `report`, every report after the overview | `scan`, `listen`, `host`, `report` |
| `--format FORMAT` | the report's format: `text`, `markdown`, `html`, `json`, `cbom`; `report` also has `csv`. With a scan, any but `text` prints the full report. At the screen, `html` and `markdown` are [saved to a file](reports.md#choosing-the-output) | `scan`, `listen`, `host`, `report` |
| `--compact` | with `json` or `cbom`: one line | `scan`, `listen`, `host`, `report` |
| `--warning WORDS` | the warning to share a report with care, at the top of a full report in `text`, `markdown` or `html`. `random` (the default) changes the words each time a web page opens, and is the usual words elsewhere; `fixed` is always the usual words, `off` leaves it out, and any other sentence is shown as it is | `scan`, `listen`, `host`, `report` |
| `--policy FILE` | judge with your own [policy](policies.md) | `scan`, `listen`, `host`, `report` |
| `--save FILE` | the results file (default `hordwise.jsonl`); `-` writes JSON Lines to standard output, and cannot be used with `--full` or another `--format` | `scan`, `listen`, `host` |
| `--no-save` | save nothing | `scan`, `listen`, `host` |
| `--machine NAME` | the name to save for this machine | `scan`, `listen`, `host` |
| `--site NAME` | the network scanned; with `report` and `policy check`, use that site's results only | `scan`, `listen`, `host`, `report`, `policy check` |
| `--name NAME` | the full report of one service, client or machine | `report` |

A command refuses an option it does not have. An option that would do nothing
is also a mistake, such as `--compact` without `json` or `cbom`, `--warning` with `json`, `cbom` or `csv`, or with a scan that prints only its summary, or
`--parallel` without `--targets`. A results file that cannot be written is one too.

## Tab completion

Hordwise can complete commands and options when you press Tab.
`hordwise completion bash --help` says how to set it up; `zsh`, `fish` and
`powershell` work the same way.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | everything was scanned |
| `1` | a target could not be scanned, or a report could not be printed or saved |
| `2` | a mistake in the command line, policy file or targets file |

The exit code says whether the scan **ran**, not whether the server passed.

## Next

- [Scanning services](service-scans.md): the scan options in use.
- [Reports and results](reports.md): what each format is good for.
