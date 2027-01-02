# Reports and results

Every format, how the results file is kept, and how reports are made from it. To choose what to send to
someone, start with [Share a report](../guides/share-reports.md).

## Contents

- [Choosing the output](#choosing-the-output)
- [The results file](#the-results-file)
- [Machines and sites](#machines-and-sites)
- [One report from the file](#one-report-from-the-file)
- [Post-quantum readiness report](#post-quantum-readiness-report)
- [Next](#next)

## Choosing the output

A scan prints a short summary, or one line for each result with `scan --targets` and `listen --count`.
To print the full report too, add `--full`. For another format than text, add `--format`, which prints
the full report on its own:

| Option | What it makes | Good for |
| --- | --- | --- |
| `--full` | A readable report | The terminal |
| `--format markdown` | The same report as [Markdown](web-reports.md) | A ticket, wiki or pull request |
| `--format html` | One [web page](web-reports.md) | A browser or an email attachment |
| `--format json` | Every detail as [JSON](#the-json-report) | Other programs |
| `--format cbom` | A [CBOM](cbom.md), a standard list of your cryptography | Inventory tools |
| `--compact` | With `json` or `cbom`: one line, not indented | Sending to another program |
| `--warning WORDS` | For the warning to share with care, in `text`, `markdown` and `html`, not in the data formats: `random` (the default; only a web page changes its words), `fixed`, `off` or your own words | An organisation's own wording |

You never need to scan again for another format, as `hordwise report` can make every one of them from the
results file.

Reports go to standard output; progress messages and errors to standard error.

On screen, with no `>` or `|`, a web page or Markdown is saved in the current
folder instead, such as `example.com-443.html`. Hordwise never
writes over a file, and only you can read it, as with
[a new results file](#keep-it-private).

**The text report is for reading,** and may change. For scripts and searches,
use [the JSON report in a script](json-recipes.md).

**`{U+202E}` in a name** stands for an invisible character that would reverse
the letters after it, and make the name read as another one. Be wary of a
certificate that has one. The JSON keeps the name as it was found.

### The JSON report

The JSON report has two layers. The report itself (`service_report`,
`client_report` or `machine_report`) is what the scan saw, exactly as the
[results file](#the-results-file) keeps it. `judged` is what Hordwise and your
[security policy](policies.md) make of it.

```json
{
  "record": "service",
  "format": 1,
  "service_report": {
    "target": { "host": "example.com", "port": 443 },
    "tls": { "key_establishment": { "tls13_groups": [ { "name": "X25519MLKEM768" } ] } }
  },
  "judged": {
    "policy": { "name": "Hordwise standard policy", "source": "built-in" },
    "summary": { "key_establishment": { "state": "PQ only", "reason": "X25519MLKEM768" } },
    "verdicts": {
      "tls": {
        "items": [
          { "part": "tls13_group", "item": "X25519MLKEM768", "classification": "compliant" }
        ],
        "compliant": ["TLS 1.3 key establishment group: X25519MLKEM768 (compliant)"],
        "non_compliant": []
      }
    }
  }
}
```

For example, list what is non-compliant with [jq](https://jqlang.org):

```sh
hordwise example.com 443 --format json | jq -r '.judged.verdicts.tls.non_compliant[]'
```

- `null` means not known, or does not apply: `"bits": null` is a key with no size.
- An `items` entry names the list it judges (`part`) and the entry in it
  (`item`). Something not judged has no entry.
- `notes` holds the policy's notes, such as what *quantum-vulnerable* means.
- An SSH server's `authorized_keys` lists every key that can log in, under
  `user_keys`. Weak ones have a verdict with the part `weak_authorized_key`.

[The results file and the JSON report](results-file.md) describes every field.

### Certificate details

The JSON report and the CBOM keep everything a certificate says. You can look
later without scanning again. The readable reports leave these out.

In JSON, each certificate has a `details` object:

| Kind | Fields |
| --- | --- |
| Identity | Version, IP addresses, email addresses, URIs |
| What it may do | Key usage, extended key usage, basic constraints (authority or not, path length) |
| Where to check it | OCSP servers, issuer certificate addresses, CRL distribution points |
| Other | Policies, Certificate Transparency timestamps, list of extensions |
| The certificate | The SHA-256 hash of it without its signature, and `der_base64`, the whole certificate |

Certificates in a chain also have their serial number and start date. To read
`der_base64`, decode it with `base64 -d` and run `openssl x509 -inform der
-text`. Keeping it adds one or two kilobytes for each certificate.

A host scan keeps the same for the machine's certificates, their chains, and
trusted roots that are not in the system's own list (such as a private
authority). The details of listed roots are left out, as they are public.

### Connection features

For a TLS server, the JSON and CBOM also record features of the connection that
are not algorithms. The readable reports leave them out, and the policy does not
rate them.

| Feature | Why it matters |
| --- | --- |
| Extended master secret | Stops the *triple handshake* attack. |
| Secure renegotiation | Stops an attacker adding data in front of a client's. |
| Encrypt-then-MAC | Stops padding attacks such as Lucky Thirteen; only for CBC suites. |
| Compression | Should be `none`: compression inside TLS leaks secrets (CRIME). |
| Session tickets | A stolen or unchanged ticket key undoes forward secrecy. |
| OCSP stapling | The server sends proof that its certificate is not revoked. |

In JSON they are under `session_features`. A feature that could not be tested
is left out.

All but OCSP stapling are tested with the newest version older than TLS 1.3
that the server accepts, which takes one extra connection. `tested_with` and
`ocsp_tested_with` name the versions used. QUIC and VNC scans record only OCSP
stapling.

## The results file

Every scan adds its result to `hordwise.jsonl` in the current folder. Nothing
already in the file changes, and it keeps your whole history.

| What you want to do | Use |
| --- | --- |
| Choose another file. | `--save results.jsonl` |
| Save nothing. | `--no-save` |
| Send results to another program. | `--save -` (results on standard output, summary on standard error) |

Hordwise checks that it can write the file before it starts scanning.

### Keep it private

The file lists your services, their weaknesses and the software on each machine.
Hordwise makes a **new** file private:

| System | Who can read a new results file |
| --- | --- |
| Linux, FreeBSD, macOS | Its owner only (0600); after `sudo` or `doas`, that is you. |
| Windows | You, administrators and Windows itself. |

It leaves an existing file's owner and permissions alone. FAT and exFAT drives, such as
many USB sticks, have none. Others may be able to read what your shell creates,
such as redirected reports.

### Running as root or administrator

In a folder other people can write to, someone could set a trap under the
results file's name before you scan. When you run Hordwise with `sudo`, as
root, or as an elevated administrator, it does not add to a file that:

| The file | Why it is refused |
| --- | --- |
| Is a link | It could lead to any file on the machine. |
| Has a second name (a hard link) | The same. |
| Belongs to another user | They could read your results. |

Your own file is fine, including under `sudo` or `doas`. On Windows,
Administrators and Windows itself may own it too.

If Hordwise refuses a file, it says why before it scans. Choose another file
with `--save FILE`, or change the file's owner.

### What is in it

The file is *JSON Lines*: one complete JSON record on each line. You can read it with jq, PowerShell's
`ConvertFrom-Json` or a text editor. It holds what the scan saw and no verdicts: `hordwise report`
judges every record afresh, with the policy you give or the built-in one.
[The results file and the JSON report](results-file.md) describes every field.

| Question | Answer |
| --- | --- |
| What if a write is cut off? | At most the last line is damaged. It is skipped, with a warning. |
| Can one file collect many machines? | Yes. Carry it from machine to machine. |
| Can they write at the same time? | No: lines can mix, and are then skipped. Give each its own file. |
| Can it read files from another version? | A later version may change the layout of the file. Hordwise then warns you, and says whether to scan again or use a newer version. |

## Machines and sites

A service is normally known by its name (or address) and port. Scanning
`www.example.com 443` from two machines gives one service, and the newer result
wins. TCP and UDP on one port are two services.

Some names mean different things in different places:

| Name | Kept apart by |
| --- | --- |
| `localhost`, `127.0.0.1`, `::1`, and listening-mode clients | The machine that ran the scan |
| Private addresses, names with no dot and `.local` names | The site; without one, the machine that ran the scan |

A report then names the machine that ran the scan, as in `10.0.0.5:443 (scanned from laptop1)`.
A client's name says which machine and port it connected to, as in
`client 10.0.0.9 (connected to laptop1, port 8443)`.

**Name your networks** with `--site NAME`, or `site=NAME` on a line of a targets
file. Scans from every machine at that site are then put together:

```sh
hordwise scan --targets london.txt --site london --save results.jsonl
hordwise scan --targets leeds.txt --site leeds --save results.jsonl
```

Spelling matters: `london` and `ldn` are two sites. To report on one, add
`--site NAME` to a `report` command.

Hordwise tells machines apart by a machine ID from the operating system. It
saves only a short hash of it. Cloned virtual machines can share an ID; give
each its own name with `--machine NAME`.

### Which machine a service runs on

When you have scanned both a service and the machine behind it, the readiness
report and the [CBOM](cbom.md) show them together. A service's weakness can then
be followed to the machine's software.

- They match by an IP address the machine has, or, for `localhost`, by the
  machine that ran the scan.
- Both results need the same site, or none.
- When several machines have the address, the one that ran the scan is chosen.
  Otherwise there is no match, and the report says why.
- Addresses used inside a machine (such as Docker's `172.17.0.1`) match only
  when the scan ran on that machine.
- A service behind a load balancer or address translation cannot be matched.

## One report from the file

To see the full report of one service, client or machine, add `--name NAME`:

```sh
hordwise report results.jsonl --name www.example.com:443
hordwise report results.jsonl --name web01 --format html > web01.html
```

The name is a service's host, alone or with its port, a client's IP address, or a
machine's name or ID. You can write the port as you do for a scan: `www.example.com:443` or
`"www.example.com 443"`, in quotes because of the space. Capitals do not matter, and any format but
`csv` works.

If the name fits several results, such as one host on two ports, Hordwise shows
every report:

| Format | Several reports become |
| --- | --- |
| `text`, `json` | One after another |
| `markdown`, `html` | One page with an overview |
| `cbom` | One CBOM |

A web or Markdown page cannot hold a machine beside other results: use
`--format text`, or narrow the choice with `--site NAME`. If nothing matches, the
error lists what the file holds.

## Post-quantum readiness report

To compare your systems, report on a results file without `--name`:

```sh
hordwise report results.jsonl                                  # text, worst first
hordwise report results.jsonl --format html > readiness.html   # a web page
hordwise report results.jsonl --format csv > readiness.csv     # for a spreadsheet
```

A file with a single result gives that result's full report instead (except as
`json` or `csv`). `markdown` and `json` work too.

The CSV starts with a byte order mark, so that Excel reads names that are not plain
ASCII correctly. A program that reads the file may need to skip it.

The report starts by counting the answers:

```text
KEY ESTABLISHMENT  NO PQ  ENCRYPTION OPTIONAL  CLASSICAL PREFERRED  UNKNOWN  PQ WITH FALLBACK  PQ ONLY  TOTAL
Services           1      0                    0                    0        1                 0        2
Clients            0      0                    0                    0        0                 0        0

KEY ESTABLISHMENT  NO PQ  PQ IN SOME SOFTWARE  UNKNOWN  PQ IN ALL SOFTWARE  TOTAL
Machines           0      0                    0        0                   0

PQ READINESS  KEY ESTABLISHMENT NOT READY  UNKNOWN  AUTHENTICATION NOT READY  READY  TOTAL
Services      1                            0        0                         1      2
Machines      0                            0        0                         0      0
Clients       0                            0        0                         0      0
```

It then lists each service, machine and client, from its newest result, with
its answers and the reason, and any target whose latest scan failed.

**These reports list your weak systems: keep them private.**

### The answers

Each line has the [three answers](../start/results.md) that head that result's own report, and the two
always agree.

The report names the [security policy](policies.md) it was made with. The policy
decides whether a system with a classical certificate can be *Ready*, and an
algorithm it [does not trust](policies.md#stop-trusting-an-algorithm) does not
count. For key establishment, a post-quantum one means ML-KEM, or for SSH also
sntrup761:

| What | How it is judged |
| --- | --- |
| Service | By what it accepts, and what it chooses first. A web server and its HTTP/3 service have a line each. Oracle Net without TLS and PPTP are always *No PQ*. SMB is *Not applicable*, which counts neither for nor against. |
| Machine | By its TLS and SSH software and its VPN settings. Each part that cannot use a post-quantum key establishment method is named: what is in use first, then what programs on the disk need. |
| Container image | By its software; it has a key establishment answer only. |
| Client | By what it offers, and what it puts first. |

A machine also lists its certificates, with the service that uses each, and its SSH
servers' keys.

A machine's answers are worked out when the file is read. An improved rule in a
newer Hordwise therefore reaches old scans.

### Every report at once

Add `--full` to have the overview and then the full report of everything in it:

```sh
hordwise report results.jsonl --full --format html > everything.html
```

The overview's rows link to their reports. On the web page it is the same
overview as the readiness page, with its boxes of totals, a search box, menus
that filter by answer and site, and headings that sort a table. A report goes
when its row does, so that only what you filter for stays on the page. `--full` works
with every format but `csv`.

### Finding your way around

| Format | What to expect |
| --- | --- |
| Web page | Search, filter by answer or site, and sort by column. |
| Text, Markdown | A table of services, clients and images, and a short block for each machine. |
| CSV, JSON | Every certificate and every Go program. |

The text and Markdown reports list only a machine's first five certificates or SSH keys and
three Go programs.

The readiness page (`report` with no `--name` or `--full`) also works without a
server. Every row has a reference: S1 for the first service, M1 for a machine, I1 for an
image and C1 for a client. Lines under a row have their own, such as M1.r3
(third reason) and M1.c2 (second certificate). They stay with their rows when
you sort.

## Next

- [The CBOM](cbom.md): a standard inventory of everything found.
- [Security policies](policies.md): choose or write the standard to judge by.
- [Scan this machine](machine-scans.md): find out why a service is not ready.
