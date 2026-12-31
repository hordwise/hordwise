# Make an inventory of your cryptography

Moving to post-quantum cryptography starts with knowing what you have. This page shows how to turn
your scans into a CBOM (Cryptography Bill of Materials): a list of your algorithms, certificates and
keys that inventory and compliance tools can read.

## Quick start

After you have scanned your systems, make one CBOM of them all:

```sh
hordwise report --format cbom > environment.cbom.json
```

It holds the newest result for every service, machine and client in `hordwise.jsonl`. The format is
CycloneDX 1.7, a published standard, written as JSON.

Import the file into your inventory tool. The tool must support version 1.7, as some that know only
1.6 refuse it.

## Cover as much as you can

A CBOM lists only what was scanned. Each kind of scan adds something different:

| Scan | What it adds |
| --- | --- |
| [Your services](scan-many-services.md) | What each accepts from the network, and its certificates |
| [Your machines](scan-machines.md) | Software, settings, keys and certificates that the network does not show |
| [Your clients](check-clients.md) | What they offer |

Services and machines work best together. The CBOM then says which machine a service runs on, where
that can be told.

## Look inside it

You can ask simple questions without an inventory tool. This uses [jq](https://jqlang.org) to list the
algorithms that a quantum computer could break:

```sh
jq -r '.components[]
  | select(.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel == 0)
  | .name' environment.cbom.json | sort -u
```

The list is long for most systems. These are some of the lines from one web server:

```text
DHE 2048-bit prime
ecdsa_secp256r1_sha256
ecdsa_secp384r1_sha384
ed25519
RSA-2048
```

It includes everything that a service accepts, whether or not anyone uses it.

## Know what it leaves out

A CBOM holds facts, and no opinions. It does not say what is ready or what your policy accepts. For
that, send [a report](share-reports.md) with it.

It also lists the targets that could not be scanned, so that a gap is not mistaken for a clean result.

## Keep it up to date

Scan again after a change, and make the CBOM again. To keep a copy of each one, put the date in its
name:

```sh
hordwise report --format cbom > 2027-01.cbom.json
```

Keep these files private, as they describe your systems in detail.

## Next

- [Choose or write a policy](choose-a-policy.md): decide what counts as acceptable.
- [The CBOM](../reference/cbom.md): how each thing Hordwise finds is written down.
- [CBOM property names](../reference/cbom-properties.md): the details that CycloneDX has no field for.
