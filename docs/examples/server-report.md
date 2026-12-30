> **Share with care.** This report describes weaknesses in the systems it covers. Think before you share or save it.

# Dernspur service report

- **Target:** 127.0.0.1 port 14443
- **Protocol:** TLS
- **Detection:** TLS, chosen with `--protocol`
- **Scanned:** 2026-12-19 19:32:06 UTC, took 0.1 seconds
- **Policy:** Dernspur standard policy, version 2026-12-29 (built-in)

- **Server name sent:** server.example.com

- **Key establishment:** ✅ PQ with fallback (X25519MLKEM768; also accepts classical key establishment)
- **Authentication:** ⚠️ Classical
- **PQ readiness:** ✅ Ready

## Compliant findings

This section lists everything that meets the policy. Where a reason is given, the policy accepts it but would prefer something better.

- ✅ Protocol version: TLS 1.3
- ✅ TLS 1.3 key establishment group: X25519MLKEM768
- ✅ 2 TLS 1.3 cipher suites: TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256
- ⚠️ Protocol version: TLS 1.2
  - fallback for clients that do not support TLS 1.3
- ⚠️ 7 TLS 1.3 key establishment groups: x25519, x448, secp256r1 (P-256), secp384r1 (P-384), secp521r1 (P-521), ffdhe2048, ffdhe3072
  - fallback for clients that do not support post-quantum
- ⚠️ 5 TLS 1.2 ECDHE curves: x25519, x448, secp256r1 (P-256), secp384r1 (P-384), secp521r1 (P-521)
  - fallback for clients that do not support TLS 1.3
- ⚠️ TLS 1.2 DHE group: 2048-bit prime
  - FFDH-2048: fallback for clients that do not support TLS 1.3
- ⚠️ 3 TLS 1.3 signature schemes: rsa_pss_rsae_sha256, rsa_pss_rsae_sha384, rsa_pss_rsae_sha512
  - classical, but accepted by the policy because post-quantum certificates and keys are not yet widely available
- ⚠️ 3 TLS 1.2 signature schemes: rsa_pss_rsae_sha256, rsa_pss_rsae_sha384, rsa_pss_rsae_sha512
  - classical, but accepted by the policy because post-quantum certificates and keys are not yet widely available
- ⚠️ 3 TLS 1.2 signature schemes: rsa_pkcs1_sha256, rsa_pkcs1_sha384, rsa_pkcs1_sha512
  - classical, but accepted by the policy because post-quantum certificates and keys are not yet widely available
  - PKCS1-v1.5: older RSA signature padding, still widely used
- ⚠️ TLS 1.3 cipher suite: TLS_AES_128_GCM_SHA256
  - AES-128: a future quantum computer could weaken it; AES-256 is preferred
- ⚠️ 4 TLS 1.2 cipher suites: TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, TLS_DHE_RSA_WITH_AES_256_GCM_SHA384, TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256
  - fallback for clients that do not support TLS 1.3
- ⚠️ 2 TLS 1.2 cipher suites: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
  - fallback for clients that do not support TLS 1.3
  - AES-128: a future quantum computer could weaken it; AES-256 is preferred
- ⚠️ 2 TLS 1.2 cipher suites: TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384, TLS_DHE_RSA_WITH_AES_256_CBC_SHA256
  - fallback for clients that do not support TLS 1.3
  - CBC: GCM or ChaCha20-Poly1305 is preferred, as this does not detect tampering by itself
- ⚠️ 2 TLS 1.2 cipher suites: TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, TLS_DHE_RSA_WITH_AES_128_CBC_SHA256
  - fallback for clients that do not support TLS 1.3
  - AES-128: a future quantum computer could weaken it; AES-256 is preferred
  - CBC: GCM or ChaCha20-Poly1305 is preferred, as this does not detect tampering by itself
- ⚠️ Certificate key: RSA 2048 bits in certificate CN=server.example.com
  - classical, but accepted by the policy because post-quantum certificates and keys are not yet widely available

## Non-compliant findings

This section lists everything that the policy does not accept, with the reason. Each is a security risk that should be assessed.

- ❌ TLS 1.2 signature scheme: rsa_pkcs1_sha224
  - SHA-224: not known to be broken, but being phased out; SHA-256 is preferred
- ❌ 4 TLS 1.2 cipher suites: TLS_RSA_WITH_AES_256_GCM_SHA384, TLS_RSA_WITH_AES_128_GCM_SHA256, TLS_RSA_WITH_AES_256_CBC_SHA256, TLS_RSA_WITH_AES_128_CBC_SHA256
  - RSA key transport: anyone who obtains the private key, by theft or with a future quantum computer, can decrypt recorded traffic
- ❌ 4 TLS 1.2 cipher suites: TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, TLS_DHE_RSA_WITH_AES_256_CBC_SHA, TLS_DHE_RSA_WITH_AES_128_CBC_SHA
  - HMAC-SHA-1: not known to be broken, but being phased out
- ❌ 2 TLS 1.2 cipher suites: TLS_RSA_WITH_AES_256_CBC_SHA, TLS_RSA_WITH_AES_128_CBC_SHA
  - RSA key transport: anyone who obtains the private key, by theft or with a future quantum computer, can decrypt recorded traffic
  - HMAC-SHA-1: not known to be broken, but being phased out

## Protocol versions

This section lists the versions of TLS that the scan looked for. Only TLS 1.3 supports post-quantum key establishment.

| Version | Accepted | Policy compliance |
|---|---|---|
| TLS 1.3 | yes | ✅ compliant |
| TLS 1.2 | yes | ⚠️ compliant (fallback for clients that do not support TLS 1.3) |
| TLS 1.1 | no |  |
| TLS 1.0 | no |  |

## Key establishment

Key establishment is how two parties agree their encryption keys. If it is not post-quantum, traffic recorded today could be decrypted by a future quantum computer. This is known as "harvest now, decrypt later".

### TLS 1.3 groups

This server decides the priority, which is listed below.

| Name | ID | Type | Policy compliance |
|---|---|---|---|
| X25519MLKEM768 | 0x11EC | Hybrid post-quantum (elliptic curve + ML-KEM) | ✅ compliant |
| x25519 | 0x001D | Elliptic curve | ⚠️ compliant (fallback for clients that do not support post-quantum) |
| secp256r1 (P-256) | 0x0017 | Elliptic curve | ⚠️ compliant (fallback for clients that do not support post-quantum) |
| x448 | 0x001E | Elliptic curve | ⚠️ compliant (fallback for clients that do not support post-quantum) |
| secp384r1 (P-384) | 0x0018 | Elliptic curve | ⚠️ compliant (fallback for clients that do not support post-quantum) |
| secp521r1 (P-521) | 0x0019 | Elliptic curve | ⚠️ compliant (fallback for clients that do not support post-quantum) |
| ffdhe2048 | 0x0100 | Finite-field Diffie-Hellman | ⚠️ compliant (fallback for clients that do not support post-quantum) |
| ffdhe3072 | 0x0101 | Finite-field Diffie-Hellman | ⚠️ compliant (fallback for clients that do not support post-quantum) |

### TLS 1.2 and older: ECDHE curves

This server lets the client decide the priority. The list below is in Dernspur's own order, best first.

| Name | ID | Type | Policy compliance |
|---|---|---|---|
| x25519 | 0x001D | Elliptic curve | ⚠️ compliant (fallback for clients that do not support TLS 1.3) |
| x448 | 0x001E | Elliptic curve | ⚠️ compliant (fallback for clients that do not support TLS 1.3) |
| secp256r1 (P-256) | 0x0017 | Elliptic curve | ⚠️ compliant (fallback for clients that do not support TLS 1.3) |
| secp384r1 (P-384) | 0x0018 | Elliptic curve | ⚠️ compliant (fallback for clients that do not support TLS 1.3) |
| secp521r1 (P-521) | 0x0019 | Elliptic curve | ⚠️ compliant (fallback for clients that do not support TLS 1.3) |

### TLS 1.2 and older: DHE prime sizes

| Size | Type | Policy compliance |
|---|---|---|
| 2048 bits | Finite-field Diffie-Hellman | ⚠️ compliant (fallback for clients that do not support TLS 1.3) |

### TLS 1.2 and older: other

| Name | Accepted | Policy compliance |
|---|---|---|
| RSA key transport | yes | ❌ **non-compliant** (anyone who obtains the private key, by theft or with a future quantum computer, can decrypt recorded traffic) |

## Cipher suites

A cipher suite is a set of algorithms that protects a connection. In TLS 1.2 and older, it also decides how keys are established and which type of certificate key is used. In TLS 1.3, those are chosen separately.

### TLS 1.3

This server lets the client decide the priority. The list below is in Dernspur's own order, best first.

| Name | ID | Policy compliance |
|---|---|---|
| TLS_AES_256_GCM_SHA384 | 0x1302 | ✅ compliant |
| TLS_CHACHA20_POLY1305_SHA256 | 0x1303 | ✅ compliant |
| TLS_AES_128_GCM_SHA256 | 0x1301 | ⚠️ compliant (AES-128: a future quantum computer could weaken it; AES-256 is preferred) |

### TLS 1.2

This server lets the client decide the priority. The list below is in Dernspur's own order, best first.

| Name | ID | Key establishment | Authentication | Policy compliance |
|---|---|---|---|---|
| TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 | 0xC030 | ECDHE | RSA | ⚠️ compliant (ECDHE: fallback for clients that do not support TLS 1.3) |
| TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 | 0xCCA8 | ECDHE | RSA | ⚠️ compliant (ECDHE: fallback for clients that do not support TLS 1.3) |
| TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 | 0xC02F | ECDHE | RSA | ⚠️ compliant (ECDHE: fallback for clients that do not support TLS 1.3; AES-128: a future quantum computer could weaken it; AES-256 is preferred) |
| TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 | 0x009F | DHE | RSA | ⚠️ compliant (DHE: fallback for clients that do not support TLS 1.3) |
| TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256 | 0xCCAA | DHE | RSA | ⚠️ compliant (DHE: fallback for clients that do not support TLS 1.3) |
| TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 | 0x009E | DHE | RSA | ⚠️ compliant (DHE: fallback for clients that do not support TLS 1.3; AES-128: a future quantum computer could weaken it; AES-256 is preferred) |
| TLS_RSA_WITH_AES_256_GCM_SHA384 | 0x009D | RSA key transport | RSA | ❌ **non-compliant** (RSA key transport: anyone who obtains the private key, by theft or with a future quantum computer, can decrypt recorded traffic) |
| TLS_RSA_WITH_AES_128_GCM_SHA256 | 0x009C | RSA key transport | RSA | ❌ **non-compliant** (RSA key transport: anyone who obtains the private key, by theft or with a future quantum computer, can decrypt recorded traffic) |
| TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 | 0xC028 | ECDHE | RSA | ⚠️ compliant (ECDHE: fallback for clients that do not support TLS 1.3; CBC: GCM or ChaCha20-Poly1305 is preferred, as this does not detect tampering by itself) |
| TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 | 0xC027 | ECDHE | RSA | ⚠️ compliant (ECDHE: fallback for clients that do not support TLS 1.3; AES-128: a future quantum computer could weaken it; AES-256 is preferred; CBC: GCM or ChaCha20-Poly1305 is preferred, as this does not detect tampering by itself) |
| TLS_DHE_RSA_WITH_AES_256_CBC_SHA256 | 0x006B | DHE | RSA | ⚠️ compliant (DHE: fallback for clients that do not support TLS 1.3; CBC: GCM or ChaCha20-Poly1305 is preferred, as this does not detect tampering by itself) |
| TLS_DHE_RSA_WITH_AES_128_CBC_SHA256 | 0x0067 | DHE | RSA | ⚠️ compliant (DHE: fallback for clients that do not support TLS 1.3; AES-128: a future quantum computer could weaken it; AES-256 is preferred; CBC: GCM or ChaCha20-Poly1305 is preferred, as this does not detect tampering by itself) |
| TLS_RSA_WITH_AES_256_CBC_SHA256 | 0x003D | RSA key transport | RSA | ❌ **non-compliant** (RSA key transport: anyone who obtains the private key, by theft or with a future quantum computer, can decrypt recorded traffic) |
| TLS_RSA_WITH_AES_128_CBC_SHA256 | 0x003C | RSA key transport | RSA | ❌ **non-compliant** (RSA key transport: anyone who obtains the private key, by theft or with a future quantum computer, can decrypt recorded traffic) |
| TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA | 0xC014 | ECDHE | RSA | ❌ **non-compliant** (HMAC-SHA-1: not known to be broken, but being phased out) |
| TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA | 0xC013 | ECDHE | RSA | ❌ **non-compliant** (HMAC-SHA-1: not known to be broken, but being phased out) |
| TLS_DHE_RSA_WITH_AES_256_CBC_SHA | 0x0039 | DHE | RSA | ❌ **non-compliant** (HMAC-SHA-1: not known to be broken, but being phased out) |
| TLS_DHE_RSA_WITH_AES_128_CBC_SHA | 0x0033 | DHE | RSA | ❌ **non-compliant** (HMAC-SHA-1: not known to be broken, but being phased out) |
| TLS_RSA_WITH_AES_256_CBC_SHA | 0x0035 | RSA key transport | RSA | ❌ **non-compliant** (RSA key transport: anyone who obtains the private key, by theft or with a future quantum computer, can decrypt recorded traffic; HMAC-SHA-1: not known to be broken, but being phased out) |
| TLS_RSA_WITH_AES_128_CBC_SHA | 0x002F | RSA key transport | RSA | ❌ **non-compliant** (RSA key transport: anyone who obtains the private key, by theft or with a future quantum computer, can decrypt recorded traffic; HMAC-SHA-1: not known to be broken, but being phased out) |

## Signature schemes

Signature schemes are the algorithms that prove a server's identity. A server can only use one that matches the key in its certificate. They play no part in encrypting the traffic: see Key establishment and Cipher suites for that.

No post-quantum certificate was presented. This is a future risk: it does not put traffic recorded today at risk.

### TLS 1.3

| Name | ID | Policy compliance |
|---|---|---|
| rsa_pss_rsae_sha256 | 0x0804 | ⚠️ compliant (classical, but accepted by the policy because post-quantum certificates and keys are not yet widely available) |
| rsa_pss_rsae_sha384 | 0x0805 | ⚠️ compliant (classical, but accepted by the policy because post-quantum certificates and keys are not yet widely available) |
| rsa_pss_rsae_sha512 | 0x0806 | ⚠️ compliant (classical, but accepted by the policy because post-quantum certificates and keys are not yet widely available) |

### TLS 1.2

| Name | ID | Policy compliance |
|---|---|---|
| rsa_pss_rsae_sha256 | 0x0804 | ⚠️ compliant (classical, but accepted by the policy because post-quantum certificates and keys are not yet widely available) |
| rsa_pss_rsae_sha384 | 0x0805 | ⚠️ compliant (classical, but accepted by the policy because post-quantum certificates and keys are not yet widely available) |
| rsa_pss_rsae_sha512 | 0x0806 | ⚠️ compliant (classical, but accepted by the policy because post-quantum certificates and keys are not yet widely available) |
| rsa_pkcs1_sha256 | 0x0401 | ⚠️ compliant (classical, but accepted by the policy because post-quantum certificates and keys are not yet widely available; PKCS1-v1.5: older RSA signature padding, still widely used) |
| rsa_pkcs1_sha384 | 0x0501 | ⚠️ compliant (classical, but accepted by the policy because post-quantum certificates and keys are not yet widely available; PKCS1-v1.5: older RSA signature padding, still widely used) |
| rsa_pkcs1_sha512 | 0x0601 | ⚠️ compliant (classical, but accepted by the policy because post-quantum certificates and keys are not yet widely available; PKCS1-v1.5: older RSA signature padding, still widely used) |
| rsa_pkcs1_sha224 | 0x0301 | ❌ **non-compliant** (SHA-224: not known to be broken, but being phased out; SHA-256 is preferred) |

## Certificates

A certificate proves the server's identity. This section lists the certificates the server sent, and the certificate authorities above each one. Dernspur looks for the root authority in the scanning machine's trust store, as a server does not usually send it.

### Certificate 1

- **Subject:** CN=server.example.com
- **Issuer:** CN=server.example.com
- **Host names:** server.example.com
- **Valid:** 2026-12-19 to 2027-03-19
- **Public key:** RSA 2048 bits \[⚠️ compliant\] (classical, but accepted by the policy because post-quantum certificates and keys are not yet widely available)
- **Signed with:** RSA with SHA-256 \[not assessed against the policy\] (self-signed, which does not show who issued the certificate)
- **SHA-256:** 5246a99a3cc3b64fbcdc231d4c55c4ead78caba914fe69574e6f390c98cca2f0
- **Issuer found:** not applicable (self-signed)
- **Key identifiers:** subject 361fec57adb15c948039dc7ab2db742ab1f140f3, authority 361fec57adb15c948039dc7ab2db742ab1f140f3
- **Trusted:** no. It does not lead to a certificate authority that the scanning machine trusts.
- **Sent in:** TLS 1.2 (RSA authentication); TLS 1.3

## HTTPS request

Dernspur can ask a web server for its home page, to see whether it sends visitors to another address or offers HTTP/3. Either may need scanning too.

- **Not made:** Port 14443 is not a common web port. To check it for a redirect, use `--redirect-check on`.

## Problems

This section lists anything the scan could not do, which may leave the report incomplete.

None were found.

## Notes

This section lists how the scan was done, what it does not cover, and anything else worth knowing.

- The TLS 1.3 signature schemes listed are those the server accepted when Dernspur offered them. TLS 1.3 encrypts the signature itself, so Dernspur did not check it.
- Dernspur tests only the cipher suites, key establishment methods and signature schemes it knows about. The server may support others.
- Dernspur does not test SSL 2.0 or SSL 3.0. If the server accepts either, this report does not show it.
