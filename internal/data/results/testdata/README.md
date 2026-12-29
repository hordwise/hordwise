# A sample results file

`sample.jsonl` has the results of real scans, made from an AlmaLinux test machine:

- its own SSH server
- a Windows web server, which has HTTP/3 too
- a port with nothing listening: a failed target
- a TLS client (`curl`) in listening mode
- the machine itself, with `dernspur host --search-path /etc`

The tests in several packages read it, above all `cmd/dernspur/sample_test.go`, which
makes every kind of report from it.

It is in the current record format. When the format changes, or the words that a scan
saves, change this file to match, and read the differences in the expected reports.
