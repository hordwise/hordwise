# VPN, file sharing and disks on a machine

How `hordwise host` judges a machine's VPN connections, its file sharing, and encrypted disks. VPNs and disks
need root or administrator rights for a full answer.

## Contents

- [VPN](#vpn)
- [File sharing (SMB)](#file-sharing-smb)
- [Disk encryption](#disk-encryption)
- [Recovery agents and Network Unlock](#recovery-agents-and-network-unlock)
- [Tang server keys](#tang-server-keys)
- [The TPM](#the-tpm)
- [Limits](#limits)
- [Next](#next)

## VPN

VPN checks work on Linux and FreeBSD. The answer covers two things: the
**software** installed and the **settings** of each connection. On Windows, Hordwise reads
[Windows' own VPN server](#windows-vpn-server).

On macOS, and on a Windows machine that is not a VPN server, the report says *VPN not checked* and has a note, as
Hordwise does not read other VPN settings there.

Hordwise judges only key establishment. The other algorithms in a connection's proposals,
such as its ciphers, are listed but not judged:

```text
strongSwan connection cstest
  IKE version:                     IKEv2
  IKE proposals:                   aes256gcm16-prfsha384-ecp256-ke1_mlkem768-ke1_none
  Post-quantum key establishment:  ready
  Reason:                          asks for ML-KEM-768 first, but also accepts connections without it
```

### The software

| Software | Can use ML-KEM from |
| --- | --- |
| strongSwan | 6.0 |
| Libreswan | 5.4 (use 5.4.2, which fixes CVE-2026-115846); never in FIPS mode |
| Tailscale | 1.106, between two devices that both have it. Nothing to set. |
| NetBird | 0.85, if it is switched on at both devices |

NetBird's ML-KEM is switched on by the variable `NB_ENABLE_PQ_MLKEM=true` or by
`netbird up --enable-pq-mlkem`. Hordwise reads the variable from a running NetBird, as
root, and answers *ready* or *not ready* by it. It does not read the saved setting, as
that file holds private keys. A new enough NetBird without the variable is *unknown*.

An older one is **not ready** even before a connection is set up. Copies that nothing runs are ignored when a running copy exists.

### IPsec connections (strongSwan, Libreswan)

A connection is ready if it agrees ML-KEM whenever the other side supports it: the **first**
proposal must ask for ML-KEM, ahead of any choice without it. Examples are
strongSwan's `ecp256-ke1_mlkem768` and Libreswan's `;addke1=ml_kem_768`.

It may accept clients or servers without ML-KEM as a fallback, such as with `ke1_none` after
the ML-KEM choice, or a classical proposal after the first. The reason says so.

| These are not ready | Why |
| --- | --- |
| A classical choice first (`ke1_none-ke1_mlkem768`, or a classical proposal before the one with ML-KEM) | The connection is classical, even if the other side supports both. |
| No proposals of its own | Neither program's defaults include ML-KEM. |
| IKEv1 only | IKEv1 has no post-quantum exchange. |
| Libreswan in FIPS mode | It will not load the connection. |
| Libreswan 5.4 and 5.4.1 | The other side can skip the ML-KEM step. |

### WireGuard

WireGuard uses X25519, which a quantum computer could break. A tunnel is ready
only if **every peer has a pre-shared key**, which is mixed into its keys. X25519 is then
compliant, as the key protects the traffic too. A tunnel with no peers is not assessed, nor is
one with a pre-shared key kept outside its file, where Hordwise cannot check it. The
files cannot show whether that key was shared safely. A key of all zeros counts
as none, as WireGuard ignores it.

**Check some tunnels by hand.** Rosenpass and Mullvad add a fresh pre-shared
key while the tunnel runs. Such a tunnel shows as not ready although it is
safe, as the key is never written to a file. The same applies to a key added by
`wg set` or a `PostUp` command.

### Windows VPN server

Windows Server has a VPN server of its own, Routing and Remote Access. Hordwise reads which types of VPN are on,
and what each one allows:

```text
  TYPE   STATE  POST-QUANTUM  REASON
  -----  -----  ------------  --------------------------------------------------
  IKEv2  on     not ready     Windows' default policy for IKEv2 has no ML-KEM
  SSTP   on     ready         Uses Windows' own TLS (SChannel), which has ML-KEM
  L2TP   off
  PPTP   off
```

| Type | What its answer depends on |
| --- | --- |
| IKEv2 | Always *not ready*, as Windows offers no ML-KEM for it. By default it allows only 1024-bit Diffie-Hellman, which is weak today as well. |
| SSTP | Windows' own TLS. It is ready if that has ML-KEM. |
| L2TP | Always *not ready*, as it uses IKEv1. |
| PPTP | Always *not ready*. Its login and encryption are broken too. |

A custom policy for IKEv2 or L2TP is listed with its key establishment, encryption and integrity. Without one, the key
establishment shown is that of Windows' default policy, as Hordwise's own tests found it.

- **Settings count from the next start of the service.** If someone has changed them since, the server still
  works by the old ones.
- **PPTP can answer on port 1723 even when it is off.** This report shows whether it is really on.
- **VPN connections that the machine makes to other servers** are not read.

### What is read

Only files are read, and on Windows the registry. No program is run, and private keys are never read. A
policy file changes the VPN answer only if it
[stops trusting](policies.md#stop-trusting-an-algorithm) ML-KEM.

| VPN | Files |
| --- | --- |
| strongSwan | `swanctl.conf`, `conf.d`, `ipsec.conf` |
| Libreswan | `ipsec.conf`, what it includes, and Red Hat's crypto policy |
| WireGuard | `wg-quick`, systemd-networkd and NetworkManager files |

These are usually readable by root only. Without root, the VPN answer is
*unknown*.

A Libreswan or strongSwan connection in `ipsec.conf` is left out if it is never
loaded: one with `auto=ignore`, or one with no `auto=` that others copy with
`also=`. A tunnel whose key NetworkManager keeps outside the file is also unknown.

## File sharing (SMB)

SMB is how Windows shares files, and Samba does the same on Linux and FreeBSD. The report lists the versions and
ciphers that the settings allow. Windows has separate settings for the files that this machine shares and for those it
uses on other machines:

```text
  Encryption:  not required for every connection

  VERSION          SIGNS WITH                        POLICY COMPLIANCE
  ---------------  --------------------------------  ---------------------------
  SMB 3.1.1        AES-GMAC, AES-CMAC, HMAC-SHA-256  compliant
  SMB 3.0          AES-CMAC                          compliant
  SMB 2.0 and 2.1  HMAC-SHA-256                      compliant
  SMB 1            MD5                               non-compliant (MD5: broken)
```

- **SMB 1** is non-compliant because it signs with MD5. Windows Server 2016 may still have it. Newer versions have it
  only if someone added it.
- **Encryption** is shown, but not judged. SMB works without it, and whether to require it is a matter of general
  security. A share can also require it alone, which the report does not show.
- **Post-quantum:** SMB has no public-key cryptography of its own, and does not change the answer. SMB over QUIC uses
  TLS, which a [network scan](service-scans.md) of UDP port 443 shows.
- **A changed setting** may count only after the service is next started.

### Samba

Hordwise reads `smb.conf` if Samba's file server is installed, running or not. What counts without a setting depends on
the Samba, and is read from its own files.

- **SMB 1** is listed only if the settings allow it and this Samba has it. openSUSE's is built without it.
- **SMB 3.0** is left out if the settings take away AES-128-CCM or AES-128-CMAC, as it has nothing else. SMB 2 is
  left out without HMAC-SHA256.
- **AES-GMAC** is listed only for a Samba that still has it. Security updates took it out (CVE-2026-126983).
- **Not read:** settings of one share alone, those that Samba keeps in its registry (a note says so), what Samba uses as
  a client, and Samba in containers.

To see what a running Samba accepts, [scan port 445](service-scans.md#smb).

## Disk encryption

The report lists each encrypted volume (LUKS on Linux, BitLocker on Windows, GELI on FreeBSD,
and the encryption built into ZFS on Linux and FreeBSD), its cipher and the ways it can be unlocked. The **data at rest** answer asks:
could someone with a copy of the disk open it one day with a quantum computer?

| Unlocked by | Uses public-key cryptography? |
| --- | --- |
| Passphrase, key file or recovery key | No |
| Random key, made anew each time (GELI, for swap space) | No |
| FIDO2 token | No |
| TPM 2.0 | No |
| TPM 2.0, set up with its public key | **Yes** |
| TPM 1.2 (BitLocker) | **Yes**: RSA 2048 |
| TPM 1.2 with a PIN or startup key | Not known |
| Smart card | **Yes** |
| Network unlock (Clevis with Tang, or BitLocker) | **Yes** |
| Network unlock with ML-KEM (`tang-pqc`, Clevis 26 or later) | Yes, but it is post-quantum |
| BitLocker certificate or recovery agent | **Yes** |
| BitLocker Active Directory account or group | Not known |

**One method marked with a bold Yes exposes a volume**, even if it also has a passphrase. A
method that must be combined with another does not count. A BitLocker volume with protection suspended is not ready: its key is on the disk.

Clevis's `tang-pqc` method uses an elliptic curve and ML-KEM together, and both must be broken
to open the volume. If the older `tang` method is left on the same volume, the volume is still exposed.

A TPM 2.0 normally locks the volume with a key that never leaves the chip. But `systemd-cryptenroll --tpm2-device-key` sets
up a volume for a TPM that is not there, such as on a disk prepared for another computer. It locks the volume with the TPM's public
key, and keeps both on the disk. A PIN does not help, as only the TPM checks it.

To reduce this risk, set the volume up again on its own computer. Make sure that you have its passphrase or recovery key first,
then remove the old TPM slot and add a new one:

```sh
sudo systemd-cryptenroll --wipe-slot=tpm2 /dev/sda3
sudo systemd-cryptenroll --tpm2-device=auto /dev/sda3
```

Run them separately: in one command, `systemd` can find the volume *already enrolled* and change nothing. If the old slot was tied
to a PIN or to PCRs (measurements of how the computer started), add the same options again. A copy of the disk from before the change can still be opened.

A TPM 1.2 is at less risk than network unlock, as it never stores its public
key on the disk. It still relies on RSA.

LUKS can keep a volume's header in a file or on another disk. Hordwise finds the
header if `/etc/crypttab` names it (`header=`). For any other such volume, the
answer is unknown while it is open, as the header says how it can be unlocked. A
closed one looks like random data and is not found.

On FreeBSD, any user sees the GELI volumes that are open. Closed ones, and whether a volume
opens with a passphrase, need root. GELI does not record that a key file is needed
*besides* the passphrase, which the report cannot say. A volume with the cipher `NULL` is
not ready, as nothing in it is encrypted.

ZFS encrypts each dataset (a file system or a volume) with a key of its own, or that of a
dataset above it. The report lists each key once, with the other datasets that use it.
Pools that are not imported are not seen.

Only the cipher and the kinds of unlock are recorded: no keys, passwords or
server addresses.

## Recovery agents and Network Unlock

Windows keeps some certificates whose keys open encrypted disks or files. Hordwise lists them with the
other [Windows certificate stores](machine-certificates.md#what-is-found):

| Certificate | What its key opens |
| --- | --- |
| BitLocker Network Unlock | The disks of the machines that a Windows server unlocks over the network. |
| BitLocker recovery agent | Every BitLocker disk that was set up with it. |
| Encrypting File System recovery agent | Every file that was encrypted with EFS while it was set. |
| Hyper-V virtual TPM | The virtual TPM of each virtual machine that was given one on this host. It often unlocks the virtual machine's BitLocker disk. |

**These are a risk today**, unlike most certificates, which prove who somebody is. Somebody could copy
an encrypted disk or file now, and open it with a future quantum computer. A classical key here is
therefore *non-compliant*, even if the certificate has expired.

Hyper-V makes two certificates, in the store **Shielded VM Local Certificates**. Hordwise goes by their names,
because neither says what it is for. The one for signing protects no data, and is judged as proof of identity.

The certificates of people who encrypt files with EFS are judged in the same way. See
[encryption keys](machine-encryption-keys.md#windows-certificates).

A certificate listed as from *group policy* is the setting that a machine was given. It does not mean
that a disk or file uses it. Like a Tang server's keys, these certificates do not change the data at
rest answer.

## Tang server keys

[Tang](https://github.com/latchset/tang) is a small server that lets other machines unlock their
encrypted disks over the network. If this machine is such a server (Linux or FreeBSD), the report
lists its keys:

```text
Server:  not running, and not set to start
Folder:  /var/db/tang

KEY          USED FOR          STATE    POLICY COMPLIANCE
-----------  ----------------  -------  -----------------------------------------
ECDH P-521   Unlocking disks   current  non-compliant (P-521: quantum-vulnerable)
ECDSA P-521  Signing the keys  current  compliant (classical, accepted for now)
```

| Key | What it means |
| --- | --- |
| ECDH | A risk today. Somebody could copy a disk now, and work out its key with a future quantum computer. |
| ECDSA | A future risk. The server signs its list of keys with it. |
| ML-KEM | Post-quantum. Tang 17 and later can have these. They protect only the disks that use the `tang-pqc` method of Clevis 26 or later. |

- **A replaced key still counts.** Tang hides it from new disks, and still unlocks the
  disks that were set up with it.
- **A server that is not running is listed too**, because its keys still open those disks.
- **The data at rest answer does not change**, as it is about the disks of this machine.

To reduce the risk, find the machines that use the server, and assess which hold sensitive data.
Give their disks another way to unlock, such as a TPM 2.0 chip or a passphrase. Then remove the
Tang method from those disks, as one that is left still opens them.

Reading the keys needs root. Hordwise keeps only the public part of each key, and never connects
to the server. It does not look for a Tang server in a container.

## The TPM

The TPM is the security chip. The report gives its version, maker and firmware.
If FreeBSD has not loaded its `tpm` driver, the version is shown as *unknown*, and
PROBLEMS says how to load it.
It is for information only and changes no answer.

| System | Needs |
| --- | --- |
| Linux | Root, for a TPM 2.0's maker and firmware |
| FreeBSD | Root, and the `tpm` driver (`kldload tpm`) |
| Windows | Nothing more |

## Limits

- **VPN on macOS** is not looked at, and on Windows only its own VPN server is.
- **OpenVPN** is not in the VPN section, as it uses TLS: its settings are under
  [Services' TLS settings](machine-services.md#services-tls-settings).
- **Other mesh VPNs** (such as Nebula and ZeroTier) are not looked for on the machine.
- **NetBird with Rosenpass** before 0.85 shows as not ready, as that setting is not read.
- **Tailscale's link to its own control server** still uses classical keys. The answer is about
  the traffic between devices.
- **Without root on Linux**, only unlocked disks are listed, as *unknown*.
- **BitLocker is read with PowerShell.** Where PowerShell is restricted, the
  answer is *unknown*.

## Next

- [Scan this machine](machine-scans.md): run the scan and read the summary.
- [Certificates and keys](machine-certificates.md): what proves who a machine is.
