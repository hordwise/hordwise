# Scan a VPN

VPN traffic is often worth recording, which makes a VPN one of the first things to check. This page
shows how to scan yours. You do not need an account on it, and Hordwise never logs in.

## Quick start

Find your VPN's type, and scan its address and port:

| Type | Command |
| --- | --- |
| IPsec (IKEv2) | `hordwise vpn.example.com 500` |
| SSL VPN, or Microsoft SSTP | `hordwise vpn.example.com 443` |
| OpenVPN | `hordwise vpn.example.com 1194` |

If you are not sure, look at the settings of a client that connects to it.

This is an IPsec server that is not ready:

```text
vpn.example.com port 500, IKE / IPsec VPN (UDP)
  Key establishment: No PQ (IKEv2 accepts no post-quantum key establishment)
  Authentication:    Not checked
  PQ readiness:      Key establishment not ready
```

Traffic through this VPN could be recorded now, and decrypted once there is a large quantum computer.
[Understand the results](../start/results.md) explains the answers.

An Authentication response of *Not checked* is normal for IPsec, as the server does not show its certificate to a stranger.

## See the reasons

There is no need to scan again. Read the full report as a web page:

```sh
hordwise report --name vpn.example.com:500 --format html
```

It lists everything the VPN accepts, and marks what is not ready.
[Fix what is not ready](../start/results.md#fix-what-is-not-ready) says what usually helps.

## Give the key of an OpenVPN server

Many OpenVPN servers ignore anyone without a shared key, and the scan finds nothing. If the client's
settings mention `tls-auth` or `tls-crypt`, give that key file:

```sh
hordwise vpn.example.com 1194 --openvpn-key ta.key
```

The key stays on your machine, and never appears in a report. An OpenVPN scan takes about half a
minute.

## Follow an SSL VPN to its other servers

Some SSL VPN portals send visitors on to another server. To scan that server as well:

```sh
hordwise vpn.example.com 443 --follow-redirects
```

The summary on screen is about the first server only. The full report has a report for each, the first
server's at the top.

## Check the clients too

A VPN is ready only when both ends are. To see what a client offers, [let it connect to
Hordwise](check-clients.md).

## Know what a scan cannot see

A scan sees what the VPN offers to a stranger. Check these in the VPN's own settings:

- **IPsec connections for callers it knows,** such as another office. They can have settings of their own.
- **The second channel of an SSL VPN.** Many products send their traffic over UDP, beside the portal
  that Hordwise scans.
- **WireGuard.** It does not answer strangers, and always uses classical key establishment. It resists a
  quantum computer only if you add a pre-shared key to each connection.

## Next

- [Check your clients](check-clients.md): the other end of the VPN.
- [VPNs in the protocol list](../reference/protocols.md#vpns): the products tried, and their usual
  ports.
- [Troubleshooting](../help/troubleshooting.md): when the VPN does not answer.
