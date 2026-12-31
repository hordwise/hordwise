# Use Hordwise in a script

This page shows how to run Hordwise as a scheduled job, and have it tell you when a service is not
ready. The examples use [jq](https://jqlang.org), a small program that reads JSON.

## Quick start

Scan your list of services, and save the answers as JSON:

```sh
hordwise scan --targets services.txt
hordwise report --format json > ready.json
```

Then list each one with its answer:

```sh
jq -r '.readiness_report.services[] | [.summary.pq_readiness.state, .name] | @tsv' ready.json
```

This returns something like:

```text
Key establishment not ready	old.example.com:443
Ready	www.example.com:443
```

These are the same [answers](../start/results.md#pq-readiness) as in the other reports.

## Fail a job when something is not ready

Hordwise reports what it found, and leaves the decision to you. A scan that finds a weak service has
still succeeded, and its exit code is `0`. It is `1` only if a service could not be scanned. Test the
answers instead:

```sh
jq -e '.readiness_report
  | (.not_scanned | length == 0) and all(.services[]; .summary.pq_readiness.state == "Ready")' ready.json
```

This prints `true` or `false`. With `false`, its exit code is `1`, which makes most job runners stop.

The `not_scanned` part matters. Without it, a service that was down would pass.

## Say why

This prints the reasons, ready for an email or a log:

```sh
jq -r '.readiness_report.services[]
  | select(.summary.pq_readiness.state != "Ready")
  | "\(.name): \(.summary.key_establishment.state). \(.reasons | join("; "))"' ready.json
```

This returns something like:

```text
old.example.com:443: No PQ. TLS 1.3, but no ML-KEM group accepted
```

Do not test for the words of a reason in a script, as they may change. Test
`summary.pq_readiness.state`, as above.

## Run it on a schedule

A scheduled job does not start in your folder, and needs full paths. These examples keep Hordwise and
`services.txt` in one folder, and scan at 6 o'clock every morning.

On Linux and FreeBSD, add a line with `crontab -e`:

```text
0 6 * * * cd /opt/hordwise && /opt/hordwise/hordwise scan --targets services.txt
```

On Windows, run this in PowerShell as administrator:

```powershell
$folder = 'C:\Program Files\Hordwise'
$action = New-ScheduledTaskAction -Execute "$folder\hordwise.exe" -Argument 'scan --targets services.txt' -WorkingDirectory $folder
$trigger = New-ScheduledTaskTrigger -Daily -At 6am
Register-ScheduledTask -TaskName 'Hordwise' -Action $action -Trigger $trigger -User 'SYSTEM'
```

**Only administrators should be able to change the folder** if the job runs as root or `SYSTEM`. Anyone
who can replace the program there can take over the machine.

A few habits help a job run unattended:

- **Use one folder.** Hordwise adds to `hordwise.jsonl` in the folder the job starts in, which `cd` and
  `-WorkingDirectory` set above. You can also name the file with `--save`.
- **Do not run it too often.** Once a day is plenty, and some servers block an address that connects
  frequently.
- **Keep the output private.** It lists your weak services.

## On Windows

PowerShell reads JSON without jq. [JSON recipes](../reference/json-recipes.md) has each command for
both.

## Next

- [The reference pages](../reference/README.md): every option, protocol and file, to look things up.
- [JSON recipes](../reference/json-recipes.md): expiring certificates, software in use, and more.
- [The results file and the JSON report](../reference/results-file.md): what every field means.
