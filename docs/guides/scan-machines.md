# Scan your machines

A network scan tells you that a service is not ready. A machine scan tells you why: which programs,
settings and certificates are behind it. This page shows how to scan one machine, and then many.

## Quick start

Copy Hordwise to the machine, and run it there:

```sh
sudo hordwise host
```

On Windows, leave out `sudo` and use an administrator's PowerShell.

```text
Scanning this machine. This can take several minutes.
web01 (this machine)
  Key establishment: PQ in some software (TLS partly ready, SSH partly ready, no VPN found)
  Authentication:    Classical
  PQ readiness:      Key establishment not ready
```

This is a common result: some programs on `web01` are ready and others are not.

It is safe on a live server. Hordwise changes no software or settings, and makes no network
connections. The only file it writes is its results file, `hordwise.jsonl`.

It also works without administrator rights, but sees less, and the report says what it missed.

## Find out what to change

Read the full report as a web page:

```sh
hordwise report --name web01 --format html
```

Start with the software marked red that has a program and "listening on" beside it. Other machines can
reach it now. Then look at what is running, and last at what is only on the disk.

**Do not delete a library because nothing seems to use it.** Hordwise
[cannot always tell](../reference/machine-scans.md#unused-may-not-mean-unused).

## See what the services really accept

Settings do not always tell the whole story. This also connects to the services on the machine, and
reports what each one accepts:

```sh
sudo hordwise host --probe-services
```

It makes many short connections, which appear in the services' logs. A tool such as fail2ban may
react to them.

## Leave out large folders

The search covers every local disk. On a file server, leave out the storage:

```sh
sudo hordwise host --skip-path /srv/share
```

The report lists what you left out, as the answers do not cover it.

## Scan many machines

Run Hordwise on each machine, from a file share or a USB stick. Give each its own results file:

```sh
sudo hordwise host --save web01.jsonl
```

Collect the files in one folder, and join them:

```sh
cat *.jsonl > ../all.jsonl
```

On Windows, use `type *.jsonl > ..\all.jsonl` in a Command Prompt.

One report then covers them all, beginning with the machines that most need attention:

```sh
hordwise report ../all.jsonl --format html
```

If you cloned virtual machines from one image, add `--machine NAME` to each scan. They can otherwise
look like the same machine.

## Next

- [Scan many services](scan-many-services.md): the view from the network. The report then shows each
  service beside its machine.
- [Make an inventory](make-an-inventory.md): list all the cryptography you found.
- [Scanning this machine](../reference/machine-scans.md): containers, every option, and the limits.
