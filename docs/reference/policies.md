# Security policies

A security policy decides which cryptography follows your organisation's
standard. This page explains the two built-in ones, and helps you write your own.

For a shorter introduction, see [Choose or write a policy](../guides/choose-a-policy.md).

## Contents

- [Quick start](#quick-start)
- [The two built-in policies](#the-two-built-in-policies)
- [Reading the results](#reading-the-results)
- [Write your own policy](#write-your-own-policy)
- [Stop trusting an algorithm](#stop-trusting-an-algorithm)
- [How certificates are judged](#how-certificates-are-judged)
- [Check your policy](#check-your-policy)
- [Next](#next)

## Quick start

```sh
hordwise example.com 443 --full                             # the standard policy
hordwise example.com 443 --full --policy strict             # the strict one
hordwise policy write > my-policy.json                      # copy the standard policy
hordwise example.com 443 --full --policy my-policy.json     # scan with yours
```

A policy changes the verdicts, never the facts. Saved results can be judged
again: `hordwise report --policy strict --name web01`.

## The two built-in policies

Each one answers a different question:

| Policy | The question it answers |
| --- | --- |
| `standard` (the default) | Is this as good as a well-run public system can be today? |
| `strict` | Is this ready for the next step, which not everyone can take yet? |

Today `strict` refuses two things that `standard` accepts: **classical certificates and
host keys**, as post-quantum ones are not yet widely available, and **TLS 1.2 as a
fallback**. Once everyone can do without them, `standard` will refuse them too.

*Classical* means the public-key cryptography used until now: RSA, ECDSA,
Ed25519 and Diffie-Hellman of every kind (X25519, P-256, ECDHE, DHE). A large
quantum computer could break all of it, and a bigger key does not help.

| What | `standard` | `strict` |
| --- | --- | --- |
| Post-quantum key establishment: ML-KEM, or a hybrid such as X25519MLKEM768 | compliant | compliant |
| Classical key establishment as a **fallback** | compliant | compliant |
| TLS 1.2 as a **fallback** | compliant | **non-compliant** |
| Either where no post-quantum is offered, or classical is chosen first | **non-compliant** | **non-compliant** |
| Classical certificates, certificate authorities and SSH host keys | compliant | **non-compliant** |
| Post-quantum certificates and keys (ML-DSA, SLH-DSA) | compliant | compliant |
| Classical keys that sign software (packages, Secure Boot) | **non-compliant** | **non-compliant** |
| Software with no ML-KEM (host scan) | **non-compliant** | **non-compliant** |
| AES-128 | compliant; the policy prefers a 256-bit key | the same |
| Deprecated or weak: SHA-1, SHA-224, 3DES, TLS 1.0, RSA key transport, RSA 1024 bits | **non-compliant** | **non-compliant** |

The reasons:

- **Key establishment comes first** because traffic recorded today can be decrypted
  once there is a quantum computer ("harvest now, decrypt later"). A classical
  certificate puts no recorded traffic at risk: it could be forged only once
  there is such a computer.
- **A fallback** is what a server keeps for clients without post-quantum key
  establishment, or without TLS 1.3. A client that prefers post-quantum is given it. If the
  server chooses classical first, even that client is given classical, which is no fallback.
  Nor is a connection with no encryption.
- **TLS 1.2** will never have post-quantum key establishment. Its clients need TLS 1.3
  first.
- **A hybrid** pairs a classical exchange with ML-KEM (or sntrup761, a
  post-quantum key establishment method that SSH uses), and stays safe if either half holds.
  A weak classical half (such as P-224) still fails.
- **AES-128** is rated lower because a quantum computer could weaken it (Grover's
  algorithm). AES-128 suites are compliant, as TLS 1.3 requires them.

### Symmetric ciphers and MACs

A MAC checks that data has not been changed. In SSH and IKE it is chosen
separately from the cipher, and CBC and CTR ciphers depend on it:

| MACs on offer | CBC and CTR |
| --- | --- |
| all sound | the mode does not count against the cipher |
| a weak one (such as `hmac-sha1`) could be chosen | **non-compliant** |
| not known, or disk encryption | compliant; a mode with its own check is preferred |

In an OpenSSH settings file, a missing `MACs` line, or one starting with `+` or
`^`, leaves `hmac-sha1` on. UMAC-64 and UMAC-128 are compliant. HMAC-SHA-1,
HMAC-MD5 and HMAC-RIPEMD-160 are not. SSH compression is not judged, and only the JSON and CBOM list it.

### The standards behind them

No single standard covers everything Hordwise checks. The policies draw on several:

| Standard | What it covers |
| --- | --- |
| [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846) and [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996) | TLS 1.3, and the end of TLS 1.0 and 1.1 |
| NIST FIPS 203, 204 and 205 | ML-KEM, ML-DSA and SLH-DSA |
| [NIST SP 800-131A](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd) | algorithms being phased out, and when |
| [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) | the move to post-quantum cryptography |
| [UK NCSC TLS guidance](https://www.ncsc.gov.uk/guidance/using-tls-to-protect-data) | recommended TLS settings, hybrid post-quantum included |

The policies are stricter in places:

| What they refuse | What the standards say |
| --- | --- |
| Classical key establishment with no post-quantum beside it | NIST deprecates it after 2030 and disallows it after 2035 |
| SHA-224 and HMAC-SHA-1 | NIST accepts both today, and its 2024 draft disallows them after 2030. RFC 9846 already rules out SHA-224 signatures |

A compliant result does not prove that you meet these standards. If you must
follow one, [write a policy](#write-your-own-policy) for it.

### Cipher lists in services' settings

A setting such as nginx's `ssl_ciphers HIGH:!aNULL` chooses the cipher suites of TLS
1.2 and older. A host scan works out which suites the list allows, by the rules of OpenSSL
or GnuTLS, and judges each. The built-in policies fail two groups that common lists let in:

| Suites | Why | To leave them out, add |
| --- | --- | --- |
| `AES128-SHA`, `AES256-GCM-SHA384` and others with no `ECDHE` or `DHE` in the name | whoever obtains the private key can decrypt recorded traffic | `:!kRSA` |
| those that end in `-SHA` | SHA-1 is being phased out | `:!SHA1` |

This list has neither: `ECDHE+AESGCM:ECDHE+CHACHA20`.

Postfix makes its list from several settings, which are judged together. By default it
also allows anonymous suites, which use no certificate. To leave out all three groups, set
`smtpd_tls_exclude_ciphers = aNULL, kRSA, SHA1`. Older mail servers may then fail to
connect, or send without encryption.

GnuTLS writes its lists in another way, as in Samba's `tls priority`. There,
`NORMAL:-RSA:-SHA1` has neither.

Two files hold a list for programs that do not set their own: `openssl.cnf`
(`CipherString`) and GnuTLS's `/etc/gnutls/config`. They are judged too, in images and
containers as well. A list that changes nothing about the suites, such as `NORMAL` or
`DEFAULT@SECLEVEL=2` in these files, is not.

- **"if its TLS library still has it"** is said of RC4, 3DES, IDEA and SEED, which most
  builds of OpenSSL now leave out. They are listed only if the setting names them, or
  has `MEDIUM`.
- A finding here does not change the machine's readiness answer, as no list can add
  post-quantum key establishment.
- Suites that need a shared secret or a DSA certificate are left out.

## Reading the results

Every algorithm is broken into its building blocks ("primitives"). For example,
`ecdsa_secp256r1_sha256` is ECDSA, P-256 and SHA-256. An algorithm is given the
**worst** verdict of its parts.

| Verdict | Meaning |
| --- | --- |
| compliant | it follows the policy |
| compliant, with a reason after it | it follows the policy, but something else would be better |
| **non-compliant** | the policy does not accept it: evaluate the risk |
| **not covered** | the policy says nothing about it |

In a policy file and in JSON, the second is `compliant-not-preferred`. In JSON,
the last is `not-covered`. A web page shows the first green and the second
amber.

The lists at the top of a full report group findings with the same reasons:

```text
2 TLS 1.2 cipher suites: TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
  - HMAC-SHA-1: being phased out
```

The full report, JSON and CBOM keep a verdict for every item.

The non-compliant list starts with what is weak today, before what only a quantum
computer could break. The order is fixed, to help you compare reports line by line.

### The policy and the summary

The three lines at the top of a report are worked out from the facts, not from
these verdicts. A policy changes them in two ways only, both in its `readiness`
section:

| Setting | Values |
| --- | --- |
| `classical_authentication` | `allowed` (standard) or `refused` (strict): whether a system with a classical certificate or SSH host key, or an SSH server that accepts only classical login keys, can be **Ready** overall |
| `do_not_trust` | algorithms that [stop counting](#stop-trusting-an-algorithm) as post-quantum |

No policy can make classical key establishment count as ready.

### ECDSA names in TLS 1.2

In TLS 1.2, `ecdsa_secp256r1_sha256` and its siblings only mean "ECDSA with
this hash"; the curve comes from the certificate. A report shows:

```text
ecdsa_secp256r1_sha256 (TLS 1.2: ECDSA with SHA-256, using the server's P-384 key)
```

For a client without TLS 1.3 it says "on any curve". An
`algorithms` rule needs the whole name, with "TLS 1.2" for DTLS too.

### RSA signatures: PKCS1-v1.5 and RSA-PSS

An RSA key can sign with the older PKCS1-v1.5 padding or the newer RSA-PSS.
Both are compliant, but not post-quantum. RSA-PSS is better where you can choose:

| Where | Can you use RSA-PSS? |
| --- | --- |
| TLS connections | yes: TLS 1.3 requires it, and most current TLS 1.2 software has it |
| Certificates | sometimes: the certificate authority decides, and some software cannot read it |
| SSH | no: SSH's standard RSA methods use PKCS1-v1.5 |

## Write your own policy

You do not have to repeat a built-in policy. With `"extends": "standard"` or
`"extends": "strict"`, a file lists only your changes. This one allows
elliptic-curve key establishment everywhere until you start migrating:

```json
{
  "format": 1,
  "name": "Standard policy, allowing elliptic-curve key establishment for now",
  "version": "2026-12-11",
  "extends": "standard",
  "primitives": {
    "X25519": { "classification": "compliant-not-preferred", "reason": "allowed until our migration" },
    "P-256":  { "classification": "compliant-not-preferred", "reason": "allowed until our migration" },
    "P-384":  { "classification": "compliant-not-preferred", "reason": "allowed until our migration" },
    "ECDHE":  { "classification": "compliant-not-preferred", "reason": "allowed until our migration" }
  }
}
```

Its findings are then compliant, but the summary still says **No PQ**, because
that is a fact about the system.

A classification is `compliant`, `compliant-not-preferred` (say what would be
better in `reason`) or `non-compliant`.

`format` is the version of the policy file's layout. You may leave it out, which
means 1.

### Rules for one algorithm

Add an `algorithms` section, keyed by protocol and then by the name in the
report. The protocols are `tls`, `ssh`, `ike`, `oracle`, `pptp`, `vnc` and
`machine` (libraries found by `hordwise host`):

```json
  "algorithms": {
    "tls": {
      "SecP256r1MLKEM768": { "classification": "compliant-not-preferred", "reason": "hybrid, allowed during migration" }
    }
  }
```

### Rules for one use

A `uses` section judges a primitive differently for one way of using it:

| Use | Covers |
| --- | --- |
| `key-establishment` | TLS groups and curves, DHE primes, SSH key establishment, IKE groups |
| `end-entity` | the server's own certificate key, its handshake signatures, SSH host keys |
| `certificate-authority` | all authorities, and the schemes a client accepts in certificates |
| `certificate-authority-root` | keys in root certificates, and OpenSSH authority keys |
| `certificate-authority-intermediate` | keys and signatures of intermediate certificates, including cross-signed roots a server sends |
| `classical-fallback` | classical key establishment, where a client that prefers post-quantum is given it |
| `tls-1.2-fallback` | the same for TLS 1.2, its curves and cipher suites |
| `windows-dtls` | DTLS 1.2 in Windows' own TLS, which has no DTLS 1.3 |
| `hybrid-classical` | the classical half of a hybrid with ML-KEM or sntrup761 |
| `strong-mac` | SSH and IKE ciphers when every possible MAC passes |
| `weak-mac` | SSH and IKE ciphers when a non-compliant MAC could be chosen |
| `software-signing` | keys a machine trusts to sign software: package keys and Secure Boot (host scan) |

The most specific rule wins: a root rule, then a `certificate-authority` rule,
then the general one. Libraries follow only general rules.

The strict policy marks every classical root key as non-compliant, although only
the CA can replace it. This file accepts P-384 roots, so that a
root you cannot change does not count as a finding:

```json
{
  "name": "Strict policy, accepting P-384 roots",
  "extends": "strict",
  "uses": {
    "certificate-authority-root": {
      "ECDSA": { "classification": "compliant-not-preferred", "reason": "the CA must move to a post-quantum key, not you" },
      "P-384": { "classification": "compliant-not-preferred", "reason": "the CA must move to a post-quantum key, not you" }
    }
  }
}
```

Both built-in policies treat classical `software-signing` keys in that way.
A rule for that use can accept some.

### Names

Capitals, hyphens, underscores, dots and spaces do not matter in primitive
names: `p256`, `P_256` and `P 256` all mean `P-256`. Other common names work, such as `secp256r1`, `prime256v1`, `ffdhe2048`, `TDES` and `TLSv1.2` (the
list is in `internal/judge/policy/aliases.go`). Reports use the standard's own name.

| Mistake | What happens |
| --- | --- |
| a misspelt setting | the file is refused |
| the same name twice in one section | the file is refused |
| text after the end of the policy | the file is refused |
| one primitive named twice in a section, such as `P-256` and `p256` | the file is refused |
| a primitive Hordwise never reports, such as `P-257` | a warning; the scan goes ahead |
| `Kyber768`, `Dilithium3` or SPHINCS+ (pre-standard versions) | a warning with a hint |
| an algorithm name close to a known one | a warning with a suggestion |

```text
warning: in my-policy.json, "TLS_AES_128_GCM_SHA25", under "algorithms", "tls", is not a name that Hordwise uses. The rule applies only if a server uses exactly that name. The nearest name is "TLS_AES_128_GCM_SHA256"
```

`machine` names are not checked when the file is loaded. `hordwise policy write` lists every primitive.

## Stop trusting an algorithm

Post-quantum algorithms are young, and one may turn out to be weaker than
expected. If so, name it in your policy file, and say why:

```json
{
  "name": "Standard policy, without lattice cryptography",
  "extends": "standard",
  "readiness": {
    "do_not_trust": {
      "lattice": "weakened by the attack published in January"
    }
  }
}
```

The algorithm then stops counting everywhere: in the summary, the readiness
answers and the verdicts. Each report gives your reason near its top:

```text
Not trusted:  lattice (ML-KEM, ML-DSA, sntrup761), by the policy file: weakened by the attack
              published in January

Key establishment:  No PQ (X25519MLKEM768 is not trusted by the policy file)
```

Judge your saved results, with no new scan:

```sh
hordwise report results.jsonl --policy my-policy.json
```

You can name a whole family, one algorithm, or one size of it:

| Name | What stops counting |
| --- | --- |
| `lattice` | ML-KEM, ML-DSA and sntrup761, which rest on the same kind of mathematics |
| `hash-based` | SLH-DSA |
| `ML-KEM`, `ML-DSA`, `SLH-DSA`, `sntrup761` | that algorithm, in every size |
| `ML-KEM-768`, `ML-DSA-44` and so on | that size only |

Some points to know:

- **A hybrid counts as its classical half.** Without ML-KEM, X25519MLKEM768
  protects no more than X25519 does.
- **Software is judged by what it offers unless told otherwise.** For TLS that is
  ML-KEM-768, and for SSH both ML-KEM-768 and sntrup761. If you stop trusting
  ML-KEM alone, an SSH server that also has sntrup761 is still ready.
- **`do_not_trust` wins over every other rule** in the file.
- **A mistake stops Hordwise.** An unknown name, or one without a reason, is an
  error and not a warning, as your answers would otherwise be too good.
- **You can only make the answers stricter.** A policy file cannot add an
  algorithm that Hordwise does not count.

## How certificates are judged

Each certificate's key and signature are judged by its place in the chain: the
server's own as `end-entity`, the others as intermediate or root.

| Point | What happens |
| --- | --- |
| A root's signature on itself, or any self-signed one | not judged: it is trusted because it is in a trust store. Its key is judged |
| Which key signed | found by checking the signature, and shown: `ECDSA with SHA-256 by ECDSA P-256` |
| A weak signing key | reported once, on its own certificate |
| Servers rarely send the root | Hordwise adds it from this machine's trust store, and says so. Another machine may trust a different root |

An intermediate that a root signed with SHA-1 is flagged, but the root's own
SHA-1 signature is not.

Each certificate shows **Issuer found**: which certificate issued it, and how
that was decided (by its signature; for SHA-1 signatures that Go will not
check, by name and key identifier; or "no").

The JSON report and CBOM also keep
[everything else a certificate says](reports.md#certificate-details).

## Check your policy

To find rules that do nothing, check your policy against saved results:

```sh
hordwise policy check my-policy.json results.jsonl
```

It judges the newest result of every service, client and machine again, and lists
the rules in your file that affected none of them. Either no result used that name, or
a more specific rule always won. An algorithm you do not trust is listed too, if
no result used it. Add `--site NAME` to use one site only.

## Next

- [Scanning services](service-scans.md): see your policy at work.
- [Reports and results](reports.md): verdicts in JSON, for your own tools.
- [Host certificates](machine-certificates.md): how a machine's certificates appear.
