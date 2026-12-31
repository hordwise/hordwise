# Your first scan

This page takes you from one command to a report on several systems. You do not need to know any
cryptography.

The examples on this page start with `./hordwise`, which runs the file in the folder you are in. On
Windows, type `.\hordwise.exe` instead. The other pages say `hordwise`, for short.

**Scan only what you are allowed to scan.** A scan makes 50 to 80 connections, which can appear in
logs or set off an intrusion detection system.

## Quick start

Give Hordwise the name and port of a service, such as your own website:

```sh
./hordwise www.example.com 443
```

A few seconds later you have three answers:

```text
www.example.com port 443, TLS
  Key establishment: PQ with fallback (X25519MLKEM768; also accepts classical key establishment)
  Authentication:    Classical
  PQ readiness:      Ready

Saved to hordwise.jsonl. To read the full report as text:
  ./hordwise report --name www.example.com:443
or, as a web page:
  ./hordwise report --name www.example.com:443 --format html
```

"PQ" is short for post-quantum: safe from a future quantum computer. If yours says *No PQ*, you are
in good company. [Understand the results](results.md) explains each answer.

It works for mail, database, SSH, VPN and
[many other services](../reference/protocols.md) too, and usually finds the protocol by itself.

### See the reasons

The last line of the output gives the command for a full report. As a web page, it is the easiest to
read:

```sh
./hordwise report --name www.example.com:443 --format html
```

Every scan is saved in `hordwise.jsonl`, in the current directory, and any report is generated from this file. There is no need to scan again to create a new report, unless something changes.

## Scan a machine

A network scan only shows what a service offers. To see which software, certificates and settings are
behind it, run Hordwise on the machine itself:

```sh
sudo ./hordwise host
```

On Windows, leave out `sudo` and use an administrator's terminal. It also works without these
rights, but sees much less. It reads the local disks, which can take a few minutes. The only file it
writes is its results file, `hordwise.jsonl`.

## Scan several services

List them in a text file, one on each line:

```text
www.example.com 443
mail.example.com 25
192.0.2.10 22
```

Then scan the list:

```sh
./hordwise scan --targets services.txt
```

## Compare everything

Each time you run Hordwise in the same folder, it adds the new results to the end of `hordwise.jsonl`.
Nothing already in the file is lost. One report can then cover every service and machine you have scanned:

```sh
./hordwise report --format html
```

The report begins with those that most need attention. If you scan something twice, the report uses only the newest result.

### Combine results from several places

You may have a results file from several machines or folders. Join them into one file, and give
its name to `hordwise report`.

To save the results under a different name, add `--save FILE` when you run the scan, such as `--save web01.jsonl`, or rename `hordwise.jsonl` afterwards. Then join the files:

```sh
cat web01.jsonl web02.jsonl > all.jsonl
./hordwise report all.jsonl --format html
```

On Windows, join them in a Command Prompt with `type web01.jsonl web02.jsonl > all.jsonl`.
[Scan your machines](../guides/scan-machines.md#scan-many-machines) shows how to collect the files.

Keep the file and the reports private. They say where your systems are weak.

## Next

- [Understand the results](results.md): what the answers mean, and what to do.
- [Troubleshooting](../help/troubleshooting.md): when a scan finds less than you expected.
- [The guides](../README.md#guides): lists of services, VPNs, clients and more.
