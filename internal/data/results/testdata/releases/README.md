# Results from each release

Each `.jsonl.gz` file is a results file that a published release of Hordwise wrote. Every later
version must still read them, which `internal/render/jsonreport/releases_test.go` checks.

They were made with the programs from the release's own page, on two test machines:

- an AlmaLinux machine, scanned as root with `hordwise host --probe-services`
- its SSH and PostgreSQL servers, three services of a Windows server, and a port with nothing
  listening: a failed target
- a TLS client (`curl`) in listening mode
- a Windows Server 2022 machine, scanned as administrator with `hordwise host --probe-services`

The machines change between releases, and so do the samples. Each is compared only with its own
`.answers.txt`, which has the main answers that Hordwise gives about it.

**Never edit a sample, or make it again.** It stands for the files that people already have. The
only change to what the programs wrote is that the machines' addresses and user names were replaced.

To read one:

```sh
zcat v0.4.0.jsonl.gz > v0.4.0.jsonl
hordwise report v0.4.0.jsonl
```
