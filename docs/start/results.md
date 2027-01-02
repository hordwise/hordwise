# Understand the results

Every scan gives the same three answers. This page says what they mean, which ones matter most, and
what to do about them.

```text
old.example.com port 443, TLS
  Key establishment: No PQ (no post-quantum key establishment)
  Authentication:    Classical
  PQ readiness:      Key establishment not ready
```

*PQ* is short for post-quantum: safe from a future quantum computer (often called a *Cryptographically Relevant Quantum Computer* or *CRQC*). *Classical* is everything older.

## Key establishment

**Look at this one first.** Key establishment is how two sides agree the keys that encrypt their
traffic. If it is classical, someone can record the traffic today and decrypt it once a large quantum
computer exists. This attack is known as *Harvest Now, Decrypt Later (HNDL)*.

| Answer | What it means |
| --- | --- |
| PQ only | Only post-quantum key establishment is accepted. |
| PQ with fallback | Post-quantum if both sides support it, otherwise classical. This is a good answer today. |
| Classical preferred | Both are accepted, but classical is chosen first. |
| Encryption optional | Connections without encryption are accepted, which anyone can read today. |
| No PQ | Only classical is accepted. |
| Not applicable | The protocol has no public-key cryptography to replace, as with SMB file sharing. |

## Authentication

Authentication is how a service proves its identity, with a certificate or an SSH key.

*Classical* is acceptable and normal, as post-quantum certificates are still rare. It is a future
risk, not a present one: forging a certificate needs a working quantum computer, and does nothing to
traffic recorded earlier.

## PQ readiness

This puts the two together.

| Answer | What to do |
| --- | --- |
| Ready | Nothing about post-quantum for now. Look at the full report too, as *Ready* does not mean that the service has no other weaknesses. |
| Key establishment not ready | Start here, with the services that carry your most sensitive traffic. |
| Authentication not ready | Plan for it. You see this answer only with a policy that asks for post-quantum certificates, such as `--policy strict`. |

## Results for a machine

A machine usually has several programs that use cryptography, and some may be PQ ready while others are not.
`hordwise host` sums them up in one answer. If that answer is *PQ in some software*, the full report shows which programs are ready and which are not.

[Scanning this machine](../reference/machine-scans.md#the-answers) explains every answer.

## Fix what is not ready

The full report says why, under **Non-compliant findings**:

```sh
hordwise report --name old.example.com:443
```

| Answer | What usually helps |
| --- | --- |
| No PQ | Newer software. For many servers that means OpenSSL 3.5 or later, with TLS 1.3 switched on. |
| Classical preferred | Changing the order in the server's settings. |
| Encryption optional | Setting the server to require encryption. |

Then scan again. The new result is added to the file, and reports use the newest.

## When the answer is Unknown

Hordwise says *Unknown* when it could not find out. That does not mean *No PQ*. *PQ readiness* is *Unknown* if one of
the other two is, and the result depends on it.
[Troubleshooting](../help/troubleshooting.md) lists the usual causes.

## Next

- [Scan many services](../guides/scan-many-services.md): find out which of yours are not ready.
- [Scan your machines](../guides/scan-machines.md): find the software behind an answer.
- [Choose or write a policy](../guides/choose-a-policy.md): decide for yourself what is acceptable.
