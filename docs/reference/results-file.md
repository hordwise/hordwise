# The results file and the JSON report

What is in a record, and what a program reading it can rely on. This page is for anyone who wants to build
something around Hordwise, such as a collector, a database or a web page. To read a report yourself, see
[Reports and results](reports.md).

There is one layout to learn. A line of the results file and a report printed
with `--format json` are the same record. The report adds
[one block](#the-json-report-and-its-judged-block), `judged`, for what
Hordwise worked out.

> **Draft.** This page describes format 1, which Hordwise writes. The principles below are settled, and every
> field is listed in the [formal schema](#the-formal-schema). Fields may still change until the schema is called
> stable.

## Contents

- [The shape of the file](#the-shape-of-the-file)
- [The four kinds of record](#the-four-kinds-of-record)
- [The JSON report and its `judged` block](#the-json-report-and-its-judged-block)
- [How values are written](#how-values-are-written)
- [How much a scan covered](#how-much-a-scan-covered)
- [The formal schema](#the-formal-schema)
- [The principles](#the-principles)
- [Changes over time](#changes-over-time)
- [If you are building a collector or a database](#if-you-are-building-a-collector-or-a-database)
- [Open points](#open-points)
- [Next](#next)

## The shape of the file

The results file is JSON Lines: one complete JSON record on each line, added to
the end of the file after every scan. Nothing already in the file is ever
changed. Any tool that reads JSON can read it.

Every record starts with the same few fields, followed by the report itself:

```json
{"record":"service","format":1,"hordwise_version":"v0.1.0",
 "saved_at":"2026-12-17T10:02:41Z","scanned_from":"scan-box",
 "machine_id":"5bba1bd9dde58877","machine_id_source":"system",
 "site":"london",
 "record_id":"019a2f6e-8c1d-7b42-9a3e-5d0c2f7b1e64",
 "run_id":"019a2f6e-8a90-7c15-b7d2-4e91a6c03f28",
 "run_targets":1,"service_report":{ ... }}
```

(Shown on several lines to be readable; in the file it is one line.)

| Field | Meaning |
| --- | --- |
| `record` | The kind of record: `service`, `client`, `machine` or `error`. |
| `format` | The version of the record's layout (see [Changes over time](#changes-over-time)). |
| `hordwise_version` | The version of Hordwise that wrote it. |
| `record_id` | A UUID that tells this record from every other. |
| `run_id` | A UUID shared by the records of one run of hordwise: a list of targets, one machine scan or one listening session. |
| `run_targets` | How many targets the run had, each making one record; `null` for a listening session, which has no number known in advance. |
| `saved_at` | When it was written, in UTC (by the scanning machine's clock). |
| `scanned_from`, `machine_id`, `machine_id_source` | The machine Hordwise ran on, and where its identifier came from (`system`, `mac`, `hostname` or `option`; the first is the most dependable). |
| `site` | The network the scan was made in, if the person scanning said (`--site`). |

The report is in a field named for the kind: `service_report`, `client_report`
or `machine_report`.

## The four kinds of record

| Kind | What it is | Holds |
| --- | --- | --- |
| `service` | A scan of one service over the network. | `service_report` |
| `client` | A client seen in listening mode. | `client_report` |
| `machine` | A scan of the machine Hordwise ran on (`hordwise host`). | `machine_report` |
| `error` | A target that could not be scanned. | `target` (its `host`, and its `port` as a number) and `error` |

A failed scan is kept as a record of its own, so that a missing service shows up
as missing.

### What identifies a thing

Several records can describe the same thing at different times. Hordwise
treats these as the same thing, and keeps the newest as the current state
(the older ones stay in the file as history):

- **A service:** its host name or address, its port and the name asked for
  (`target.name`, there only when it is not the host), with the site if there
  was one. The machine that scanned is part
  of the identity too for `localhost`, and, when there is no site, for a name
  or address that means something only on its own network: a name with no dot
  (`web01`), a `.local` name, or a private, link-local or shared
  (100.64.0.0/10) address. Two networks can each have their own. TCP and UDP
  on one port are two services: a service report's `target.transport` says which
  it was.
- **A client:** its address, the port it connected to, the protocol, how it
  introduced itself (`introduced`, an SSH client's banner), the machine it
  connected to, and the site.
- **A machine:** its machine identifier and the site.

### Who says what

Hordwise makes `record_id` and `run_id` itself, when it writes the record,
and needs no server to ask. They tell records apart but prove nothing, as
anyone who can write a record can choose them.

`saved_at` is the scanning machine's claim about the time, and that machine's
clock may be wrong. A central store should record for itself when a record
arrived and who sent it.

## The JSON report and its `judged` block

`--format json` prints the record above with one more field, `judged`. It holds
everything that Hordwise worked out. It is made afresh each time, with the policy you give and the rules
of the version you run.

| In `judged` | What it holds |
| --- | --- |
| `hordwise_version` | The version whose rules these are, which can be newer than the one that scanned. |
| `policy` | The security policy used, and in `do_not_trust` the algorithms it [does not trust](policies.md#stop-trusting-an-algorithm). |
| `summary` | The three lines at the top of a report: `key_establishment`, `authentication` and `pq_readiness`, each with a `state` (a fixed word) and a `reason` (a sentence). |
| `verdicts` | The policy's verdicts, by protocol for a service or client (`tls`, `ssh`) and by topic for a machine (`library`, `openssh_server`, `machine_certificates`). |
| `readiness` | For a machine: an answer on each topic, and the parts they come from. |
| `software` | For a machine: what each library, Java, Go program and so on can do. |
| `redirect_scan`, `quic_scan` | The same again for a scan inside a service's report. |

`verdicts` follow the policy. In `summary`, it decides whether a classical
certificate can be ready. What it does not trust counts in neither `summary` nor
`readiness`. It never changes `software`
([why](../internals/overview.md#facts-policy-and-readiness)).

**To find what a verdict is about,** match its `part` and `item`. `part` names the
list (`tls13_group`, `library`) and `item` the entry in it: an algorithm's name, a
certificate's SHA-256 fingerprint or a file's path. `software` uses the same two.

**The number of documents** depends on what you asked for:

| You asked for | What Hordwise writes |
| --- | --- |
| One service, client or machine | One document, indented (one line with `--compact`). |
| Several targets, clients or results | JSON Lines: one document on each line. A target that could not be scanned is an `error` record. |
| `hordwise report FILE` | One document with `"record": "readiness"`, which has the overview in `readiness_report`. |
| `hordwise report FILE --full` | JSON Lines: the overview, then every report. |

`hordwise report` also reads documents printed on one line each. It ignores
`judged` and judges the facts again.

## How values are written

These hold everywhere in a record of format 1.

| Kind of value | How it is written | When it is not known |
| --- | --- | --- |
| Yes or no | `true` or `false` | `null`, which also means *does not apply*. |
| Port | A number: `443` | `null` |
| Key size in bits | A number: `3072` | `null` (also for a thing with no key size). |
| Count | A number | Always written. |
| List | `[...]` | An empty list is `[]`, never `null`. |
| A part of a report, such as `tpm` or `ssh` | An object | `null` when there is none. |
| Text | A string | Usually left out when empty. |
| Time | RFC 3339, in UTC, to the second | |
| Duration | A number of seconds, in a field ending `_seconds` | |

The difference between `false` and `null` matters. `"fips_mode":false` says
that the scan looked and FIPS mode is off; `"fips_mode":null` says that it
could not tell. A program should not treat the two alike.

Every field name is lower case with underscores.

## How much a scan covered

An empty list can mean that a scan found nothing, or that it never looked. To
tell the two apart, each service, client and machine report has a `coverage`
object:

| Field | What it holds |
| --- | --- |
| `complete` | `true` if nothing stopped the scan from checking what it set out to check. |
| `incomplete` | Why not, in fixed words such as `"no answer"`, `"blocked"` or `"not administrator"`. |
| `not_looked_at` | Parts left out, such as `"service_check"` when you did not use `--probe-services` (not for clients). |
| `options` | The options that change what a scan looks at, such as the timeout. |

The report's `problems` and `notes` explain, in sentences, what happened.

- **A host scan run without administrator (root) rights is never complete.**
- **`complete` is about this scan's own checks.** Some things are never
  checked, such as SSL 2.0.
- **A redirect or QUIC scan** inside a service report has its own `coverage`.
- **An `error` record** has none: the scan did not happen.
- **Records from older releases** have `"coverage": null`, or no such field.

## The formal schema

[schema/record.schema.json](../schema/record.schema.json) describes one line of a
format 1 results file, or one JSON report, as a
[JSON Schema](https://json-schema.org/) (draft 2020-12). It lists every field, its type, what it holds, and which fields are always
there. Most JSON Schema libraries can check a record against it, or generate
types from it.

A few things to know when using it:

- **Check one line at a time,** not the whole file, and only lines whose
  `format` is 1.
- **It allows fields it does not list,** because a later Hordwise may add
  some. Do not tighten it to reject them.
- **A field that is missing was not looked at.** A field added after v0.1.0 is not under `required`,
  because older records do not have it. Show it as *not checked*, and not as *none found*.
- **Fixed words are listed under `examples`.** Where a text field holds one of
  a set of words, such as `"listening"`, `"running"` or `"not seen"`, the list
  is every word this version of Hordwise writes. It is not an `enum`, because
  a later version may add a word, and such a record should not be rejected.
  An empty string can also appear, meaning not set or not known.
- **Text without a list is for people to read,** or comes from the thing
  scanned, such as a name or a version. Do not rely on its wording.
- **A results file never holds `judged` or `readiness_report`,** although the
  schema describes both, as they are part of the JSON report.

The schema is made from the program's own types, and Hordwise's tests fail if
the two differ or a field has no description.

## The principles

These rules decide what may be in a record. They are meant to stay fixed.

### 1. A record holds facts, and only facts

A record says what the scan saw: *this server accepts the X25519MLKEM768
group*, *this file is OpenSSL 3.5.9 and the package manager says it belongs to
`openssl-libs`*. It never says what that means. It holds no verdict from a
policy, no name of the policy, no readiness answer (*ready*, *partly*, *not
ready*), and nothing about what a piece of software can do.

This is on purpose. Results come from many machines, scanned at different
times by different versions of Hordwise. If each record carried its own
judgement, the judgements would disagree. Kept as facts, a record can be judged
again whenever the policy or the rules improve, with no new scan. Hordwise
does this every time it reads a results file.

### 2. What can be worked out is not saved

If a value follows from other facts in the record, it is not stored beside
them; it is worked out when the record is read. A certificate's key algorithm
and signature are facts. Whether that certificate is *ready for post-quantum
cryptography* is a conclusion drawn from them, and is not in the record.

The same goes for software. A record has a library's version, and the names
that were looked for and found in its file. That this version has ML-KEM is
Hordwise's knowledge, and it may be corrected later.

A fact that only the scanned machine could supply is recorded as that fact.
For example, which programs have a given library file open is recorded as
`readiness_facts`, because it cannot be found out later from anywhere else.

### 3. What the scan saw is kept as it was written

Some things cannot be recreated after the event: a banner a server sent, the
reason a file could not be read ("permission denied"), the comment on an SSH
key. They are kept in plain English, exactly as the scan wrote them.

Two things follow for a program that reads them:

- A sentence is for people to read. Do not match on its wording, which a later
  version may improve.
- Anything a program needs to match or count is in a field of its own, as a
  number, a true or false, or a short fixed word, not inside a sentence.

### 4. A record stands on its own

Each line holds everything needed to understand that scan. It can be moved,
copied, sent to a server or stored without the lines around it.

### 5. Records are never edited

A record is written once. A correction is a new scan, which becomes the newest
record for that thing.

## Changes over time

Hordwise reads one format, 1. It skips a record of an earlier format, and
gives a warning that says to scan again. It reads what it can of a later format,
and warns that some answers may be missing or wrong. Upgrade the machine that
reads the results before the machines that write them.

- **Fields are only added.** A field is not removed, renamed or given a new
  meaning in the same format. A reader ignores a field it does not know.
- **The format number goes up** only when an older reader would misread a
  record.
- **One file can hold several formats,** as records already in it are never
  rewritten. Check `format` on each line.
- **A field Hordwise does not know** gives a warning, once, and the rest of
  the record is read.

## If you are building a collector or a database

- **Keep the whole line as it arrived,** and take a few fields out for
  searching: `record`, `format`, `saved_at`, `machine_id`, `site`, and the
  name of the service or machine. A newer Hordwise adds fields; if you keep
  the line, you lose nothing when it does.
- **Recognise a record you already have** by its `record_id`. Keep the first
  copy, and report it if a later one differs.
- **Look for missing records** by counting those with one `run_id` against
  their `run_targets`. Fewer means that some have not arrived, or that the run
  was stopped before it finished.
- **Do not reject a record because of a field you do not know.** Store it.
- **Judge on reading,** with the policy you want, as Hordwise does. The
  records hold no verdicts to copy. `hordwise report FILE --full --format json`
  gives every current record with its `judged` block.
- **Do not trust `saved_at` to be right.** It is the scanning machine's clock.
  Keep the time your own system received the record as well.
- **Expect large records.** A host record is commonly 40 to 350 kilobytes, much
  of it the machine's trusted root certificates and the services it checked.
  The text compresses well.
- **Treat the store as sensitive.** Records name services and machines, their
  addresses, users, file paths and certificates, and what is weak about each.
  They never hold passwords or private keys, but an attacker would still find
  them useful. Hordwise keeps a new results file
  [private](reports.md#the-results-file); a central
  store deserves the same care.

## Open points

This is undecided:

- The judging code is inside the program. How a separate web page applies a
  policy to the records is to be decided.

## Next

- [Reports and results](reports.md): use the results file day to day.
- [Internals](../internals/overview.md): how the facts in a record are found.
