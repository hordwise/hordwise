# Remote Desktop and RADIUS on Windows

How `hordwise host` judges two ways in to a Windows machine or its network: Remote Desktop, and Windows' RADIUS server.
RADIUS needs administrator rights.

## Contents

- [Remote Desktop](#remote-desktop)
- [RADIUS server](#radius-server)
- [Limits](#limits)
- [Next](#next)

## Remote Desktop

Remote Desktop uses TLS today. It also has an older encryption of its own, which its settings can still allow:

```text
REMOTE DESKTOP
--------------
  Port:                           3389
  Encryption:                     TLS or its own, as the client chooses
  Login before connecting (NLA):  no

  Remote Desktop's own encryption
  -------------------------------

    KEY ESTABLISHMENT  POLICY COMPLIANCE
    -----------------  --------------------------------------------------------------
    RSA key transport  non-compliant (RSA key transport: recorded traffic is at risk)

    CIPHER                 POLICY COMPLIANCE
    ---------------------  ----------------------------------------------------------------------------
    Triple DES             non-compliant (3DES: 64-bit block size; deprecated; HMAC-SHA-1: being phased
                           out)
    RC4 with 128-bit keys  non-compliant (RC4: broken, and deprecated by the standards for TLS, SSH and
                           Kerberos; MD5: broken)
```

None of it meets the built-in policies. The section is left out if Remote Desktop is turned off.

Three settings decide what a client can use. A group policy counts before the machine's own setting:

| Setting | What it does |
| --- | --- |
| Network Level Authentication (NLA) | If it is required, only TLS is accepted, whatever the other two say. |
| Security layer | Chooses TLS, the old encryption, or either. |
| Encryption level | Chooses the old encryption's ciphers. At the lowest level, a server that allows either uses the old encryption alone. |

- **A changed encryption level** in a group policy, and FIPS mode, count only after the service is next started.
- **TLS** is Windows' own. Its versions and key establishment are under
  [Windows' own TLS](machine-software.md).

To see what a client is really offered, [scan port 3389](service-scans.md#remote-desktop).

## RADIUS server

A RADIUS server decides who may log in to Wi-Fi, VPNs and network equipment. In Windows Server it is called Network Policy
Server. The report lists its network policies in the order that the server tries them, and the ways of logging in that
each accepts:

```text
RADIUS SERVER (NETWORK POLICY SERVER)
-------------------------------------
  Wi-Fi
  -----
    Access:       allowed
    Certificate:  thumbprint 0102030405060708090A0B0C0D0E0F1011121314

    LOGIN           POLICY COMPLIANCE
    --------------  -------------------------------------------
    PEAP            not assessed (it works inside Windows' TLS)
    EAP-MS-CHAP v2  non-compliant (DES: 56-bit key; broken)
```

| Login | How it is judged |
| --- | --- |
| PAP, CHAP, EAP-MD5 | By MD5, which is broken. |
| MS-CHAP, MS-CHAP v2 | By DES, which is broken. |
| PEAP, EAP-TLS | Not on their own, as they work inside Windows' TLS. |

- **The certificate** that a policy names is under [Certificates and keys](machine-certificates.md), marked as used by RADIUS.
- **A policy that refuses access** is listed, but its logins are not judged. A user whose own account allows access
  can still log in through it.
- **Policies that are turned off** are left out. The section is missing if the server itself is disabled.

Hordwise reads the settings file, `C:\Windows\System32\ias\ias.xml`. It never keeps or shows the secrets that the server
shares with network equipment.

## Limits

- **The RADIUS protocol itself** protects its messages with MD5, whatever the policies say. Hordwise does not report this.
- **The login inside PEAP** is not listed for the policy. It is often MS-CHAP v2, which TLS then protects.
- **Connection request policies**, which can pass logins to another server, are not read.
- **Other RADIUS servers**, such as FreeRADIUS, are not looked at.
- **Remote Desktop's answer is not part of the machine's readiness.** Look for it under **Non-compliant findings**.

## Next

- [Scan this machine](machine-scans.md): run the scan and read the summary.
- [VPN, file sharing and disks](machine-vpn-disk.md): Windows' VPN server, and more.
