# Reference

These pages hold every detail, to look things up in. To learn how to do something, start with
[the guides](../README.md#guides).

## Commands

| Page | What it lists |
| --- | --- |
| [Commands and options](commands.md) | Everything you can type, and the exit codes. |

## Services and clients

| Page | What it covers |
| --- | --- |
| [Scanning services](service-scans.md) | Detection, lists of targets, redirects, and how particular servers behave. |
| [Supported protocols](protocols.md) | What can be scanned, and the products tried. |
| [Listening mode](listening.md) | What Hordwise can learn from each kind of client. |

## Machines

| Page | What it covers |
| --- | --- |
| [Scanning this machine](machine-scans.md) | What is searched, containers, what counts as in use, and the limits. |
| [TLS libraries, Java and Windows](machine-software.md) | The software that makes encrypted connections. |
| [SSH](machine-ssh.md) | Servers, clients, and the keys that can log in. |
| [Services](machine-services.md) | Services' settings, and `--probe-services`. |
| [Certificates and keys](machine-certificates.md) | Certificates, trusted authorities and signing keys. |
| [Encryption keys](machine-encryption-keys.md) | The keys of GnuPG, age, SOPS, hiera-eyaml, Windows, FreeBSD, macOS and backup programs that open encrypted data. |
| [VPN, file sharing and disks](machine-vpn-disk.md) | VPN settings, file sharing (SMB), disk encryption and the TPM. |
| [Remote Desktop, RADIUS, RustDesk and AnyDesk](machine-remote-access.md) | What Windows' Remote Desktop and RADIUS server accept, and what protects RustDesk and AnyDesk. |

## Results

| Page | What it covers |
| --- | --- |
| [Reports and results](reports.md) | Formats, the results file, machines and sites. |
| [Web pages and Markdown](web-reports.md) | Colours, buttons, searching and printing. |
| [The results file and the JSON report](results-file.md) | Every field of the JSON. |
| [JSON recipes](json-recipes.md) | Commands for jq and PowerShell. |
| [The CBOM](cbom.md) | How each finding is written in CycloneDX. |
| [CBOM property names](cbom-properties.md) | The details CycloneDX has no field for. |

## Policies

| Page | What it covers |
| --- | --- |
| [Security policies](policies.md) | The built-in policies, and every setting of a policy file. |

## Next

- [Commands and options](commands.md): the page most people want.
