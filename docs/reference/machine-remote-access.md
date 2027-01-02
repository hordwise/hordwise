# Remote access

How `hordwise host` judges six ways in to a machine or its network: Windows' Remote Desktop, Citrix desktops, Windows'
RADIUS server, and RustDesk, AnyDesk and NoMachine on any system. Run it as root or administrator, as RADIUS and most of RustDesk's settings need that.

## Contents

- [Remote Desktop](#remote-desktop)
- [Citrix](#citrix)
- [RADIUS server](#radius-server)
- [RustDesk](#rustdesk)
- [AnyDesk](#anydesk)
- [NoMachine](#nomachine)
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

## Citrix

Citrix shows a Windows desktop or program to another computer. A machine that can be reached this way has Citrix's agent, the
Virtual Delivery Agent (VDA). Hordwise reads the agent's TLS settings from the registry:

```text
  CITRIX
  ------
      TLS:                 on
      Port:                443
      Oldest version set:  TLS 1.0
      Cipher suites set:   ALL

    What Citrix can use
    -------------------
      VERSION  POLICY COMPLIANCE
      -------  -------------------------------------------------
      TLS 1.0  non-compliant (deprecated by RFC 8996)
      TLS 1.1  non-compliant (deprecated by RFC 8996)
      TLS 1.2  non-compliant (no post-quantum key establishment)
      TLS 1.3  compliant
```

- **TLS is off** unless somebody turned it on, and then allows TLS 1.0 unless somebody chose a newer version.
- **Windows has a say too.** Citrix uses Windows' own TLS, and the lists leave out what Windows' settings refuse. A set of
  cipher suites can also rule out a version: COM has none for TLS 1.3, and GOV has none for TLS 1.0 and 1.1.
- **The certificate** that Citrix uses names it under **Machine certificates**.

Without TLS, Citrix has three ways of its own to protect a session. **Hordwise cannot tell which one is in use**:

| Name | Encryption |
| --- | --- |
| Basic (the default) | Citrix says that it can be decrypted. |
| SecureICA | RC5 with 128-bit keys, which are agreed by Diffie-Hellman. |
| Secure HDX | AES-256-GCM. Citrix's documentation does not say how the key is agreed. |

A network scan recognises a Citrix desktop without TLS, usually on port 1494, and says the same. Key establishment is
*Unknown*. With TLS, the report is that of any TLS service.

**Neither scan has been tried on a real Citrix desktop.** They follow Citrix's documentation and nmap's list of services. If
yours looks different, please [open an issue](https://github.com/hordwise/hordwise/issues).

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

## RustDesk

RustDesk shows and controls the screen of a computer, with encryption of its own. How well a session is protected depends on
how the other computer connects:

```text
RUSTDESK
--------
  Program:          running
  RustDesk server:  running

  Sessions through a RustDesk server
  ----------------------------------

    PURPOSE            ALGORITHM          POLICY COMPLIANCE
    -----------------  -----------------  ------------------------------------------
    Key establishment  X25519             non-compliant (X25519: quantum-vulnerable)
    Encryption         XSalsa20-Poly1305  compliant

  Direct IP access
  ----------------

    SETTINGS                               STATE
    -------------------------------------  -----------------------------
    /root/.config/rustdesk/RustDesk2.toml  on, port 21118, not encrypted

  RustDesk's keys
  ---------------

    FILE                                  PROVES           KEY      POLICY COMPLIANCE
    ------------------------------------  ---------------  -------  ----------------------------------------
    /root/.config/rustdesk/RustDesk.toml  Computer         Ed25519  compliant (classical, accepted for now)
    /var/lib/rustdesk-server/id_ed25519   RustDesk server  Ed25519  compliant (classical, accepted for now)
```

- **Through a RustDesk server**, a session is encrypted. Its algorithms are fixed in the program, and none is post-quantum:
  someone who records a session today may be able to read it later.
- **Direct IP access** lets another computer connect straight to this one's address. RustDesk **does not encrypt it**. It is
  off unless somebody turned it on. Each user has settings of their own, as does RustDesk's service.
- **The keys** prove to others which computer or server they have reached. Hordwise never keeps or shows a private key, the
  computer's ID or its password.

### What a network scan shows

| What you scan | What the report says |
| --- | --- |
| A computer with direct IP access on | That it is not encrypted. Key establishment is *No PQ*. The port is usually 21118. |
| A RustDesk server, on port 21115 or 21116 | That it is one. Key establishment is *Not applicable*, as the two computers of a session agree the encryption between themselves. |
| The server's other ports, 21117 to 21119 | Nothing about RustDesk, as they do not say what they are. |

## AnyDesk

AnyDesk accepts connections straight to the computer, on TCP port 7070 unless another is chosen. They use ordinary TLS, and
AnyDesk makes its own certificate for them when it first starts. The report has no section for AnyDesk alone:

| Where to look | What it shows |
| --- | --- |
| **Machine certificates** | The certificate, and that its private key is in the same file. |
| **Listening services**, with [`--probe-services`](machine-services.md#connect-to-the-services) | The TLS versions and key establishment that AnyDesk accepts. |
| A network scan of the port | The same, and every cipher suite. The service is named *AnyDesk (TLS)*. |

AnyDesk 8.1.1 on Linux offers nothing post-quantum, which means that someone who records a session today may be able to read
it later. It also accepts RSA key transport in TLS 1.2. Recorded sessions that used it can be read by anyone who later obtains
the private key. **On the computer we tried, every user could read that key**, in `/etc/anydesk/service.conf`. To check yours:

```sh
ls -l /etc/anydesk/service.conf
```

## NoMachine

NoMachine accepts connections on TCP port 4000. Each side says its version, and TLS starts straight after. The Enterprise
products also have web pages, on port 4443. The report has no section for NoMachine alone:

| Where to look | What it shows |
| --- | --- |
| **Machine certificates** | The certificates that NoMachine made for itself, one for each port. |
| **Listening services**, with [`--probe-services`](machine-services.md#connect-to-the-services) | The TLS versions and key establishment that each port accepts. |
| A network scan of port 4000 | The same, and every cipher suite. The service is named *NoMachine (TLS)*. |
| [Listening mode](listening.md) | What a NoMachine program offers when it connects. |

**Check port 4000, not only the web pages.** NoMachine 10.3.10 on Linux gave two different answers on one machine:

| Port | Key establishment |
| --- | --- |
| 4000, NoMachine's own protocol | *No PQ*. It accepts only TLS 1.2, with the curve P-256. |
| 4443, the web pages | *PQ with fallback*, with X25519MLKEM768. |

Someone who records a session on port 4000 today may be able to read it once they have a quantum computer. NoMachine's
program offers nothing better when it connects, and Hordwise found no setting that changes this.

## Limits

- **The RADIUS protocol itself** protects its messages with MD5, whatever the policies say. Hordwise does not report this.
- **The login inside PEAP** is not listed for the policy. It is often MS-CHAP v2, which TLS then protects.
- **Connection request policies**, which can pass logins to another server, are not read.
- **Other RADIUS servers**, such as FreeRADIUS, are not looked at.
- **A RustDesk server's key** is found in the folder that its service names, and in the usual ones. On Windows, or if you
  start the server yourself, it is not found.
- **RustDesk in a container** is not looked at, and RustDesk Server Pro was not tried.
- **AnyDesk sessions through its maker's servers** cannot be seen by a scan.
- **AnyDesk that somebody runs without installing it** keeps its certificate in their home folder, where Hordwise does not
  look for it. A network scan still names it.
- **AnyDesk on Windows and macOS** was not tried. Its folders there are from AnyDesk's documentation.
- **Citrix's other port**, 2598 (session reliability), is not recognised. Citrix can also use DTLS over UDP, which its
  settings do not mention.
- **Ports without TLS can stay open** when Citrix's TLS is on. Citrix's own script closes them in Windows' firewall, and the
  report does not say whether that was done.
- **NoMachine's sound and video** can go over UDP, which a scan cannot see. [NoMachine says](https://kb.nomachine.com/AR11K00745)
  that it encrypts them with Blowfish, and agrees the key inside the TLS connection.
- **NoMachine on another port** is recognised by a machine scan. For a network scan, add `--protocol nomachine`.
- **NoMachine on Windows and macOS**, and its Terminal Server products, were not tried. Its folders there are from NoMachine's
  documentation.
- **What Remote Desktop, Citrix and RustDesk use is not part of the machine's readiness.** Look for them under
  **Non-compliant findings**.

## Next

- [Scan this machine](machine-scans.md): run the scan and read the summary.
- [VPN, file sharing and disks](machine-vpn-disk.md): Windows' VPN server, and more.
