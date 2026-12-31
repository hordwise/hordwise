# Share a report

This page helps you choose the right kind of report for the person who will read it, and send it
safely. You do not need to scan again, as every scan is saved in `hordwise.jsonl`.

## Quick start

For most people, send a web page:

```sh
hordwise report --format html
```

Hordwise saves the page, and says where:

```text
Saved the report to readiness.html. To choose another file, add > FILE to the command.
```

It is one file that opens in any browser, with no internet connection. It compares every system you
scanned, and can be searched, sorted and printed.

## Choose what to send

| For | Send | Command |
| --- | --- | --- |
| A manager | The comparison of all systems | `hordwise report --format html` |
| The person who runs one system | Its full report | `hordwise report --name www.example.com:443 --format html` |
| An auditor | The comparison, and every full report after it | `hordwise report --full --format html > everything.html` |
| A ticket or a wiki | One report as Markdown | `hordwise report --name www.example.com:443 --format markdown` |
| Someone with a spreadsheet | The comparison as a table | `hordwise report --format csv > readiness.csv` |

Every report explains its own answers, under **How to read this report**. The spreadsheet does not, as
it holds only the table.

## Send only one network

If you scan for several offices or customers, name the network each time you scan:

```sh
hordwise scan --targets london.txt --site london
```

You can then report on that one alone:

```sh
hordwise report --site london --format html > london.html
```

This also keeps two networks apart when both use the same private addresses, such as `10.0.0.5`.

## Before you send it

**A report says where your systems are weak.** It would help an attacker as much as it helps you.

- Send it only to people who need it, in a way that others cannot read.
- Send one system's report rather than all of them, where that is enough.
- Do not send `hordwise.jsonl` unless they need to make reports of their own.

A warning at the top of each report says this too. You can put it in your organisation's own words:

```sh
hordwise report --format html --warning "Internal use only." > readiness.html
```

## Next

- [Make an inventory](make-an-inventory.md): when an auditor asks for a CBOM.
- [Web pages and Markdown reports](../reference/web-reports.md): what the buttons and colours do.
- [Reports and results](../reference/reports.md): every format, and how results are kept.
