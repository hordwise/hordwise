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

*Not checked* is normal for IPsec, as the server does not show its certificate to a stranger.

## IPsec

Hordwise offers the server post-quantum key establishment first, and sees whether it accepts.

If the answer is *No PQ*, look for "ML-KEM" in the VPN server's documentation. Many need a newer
version, and a change to the proposals in their settings.

A server can treat callers that it knows differently, such as another office. The scan sees only what
a stranger is offered. Check the settings of those connections too.

## SSL VPNs

The scan covers the portal, which is ordinary TLS. Many products also send their traffic over a
second channel, on UDP, which cannot be seen without logging in. Check that one in the product's
settings.

If the portal sends visitors on to another server, the full report says where. To scan that server
as well:

```sh
hordwise vpn.example.com 443 --follow-redirects
```

## OpenVPN

Many OpenVPN servers ignore anyone without a shared key, and the scan finds nothing. If the client's
settings mention `tls-auth` or `tls-crypt`, give that key file:

```sh
hordwise vpn.example.com 1194 --openvpn-key ta.key
```

The key stays on your machine, and never appears in a report. An OpenVPN scan takes about half a
minute.

## WireGuard

WireGuard cannot be scanned, as it does not answer strangers. There is nothing to find out, either: it
always uses classical key establishment. It resists a quantum computer only if you add a pre-shared
key to each connection.

## Check the clients too

A VPN is ready only when both ends are. To see what a client offers, [let it connect to
Hordwise](check-clients.md).

## Next

- [Check your clients](check-clients.md): the other end of the VPN.
- [VPNs in the protocol list](../reference/protocols.md#vpns): the products tried, and their usual
  ports.
- [Troubleshooting](../help/troubleshooting.md): when the VPN does not answer.
