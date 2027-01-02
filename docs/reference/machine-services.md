# Services on a machine

A machine's libraries show what its services **can** do. A service's own settings can still switch
post-quantum key establishment off. This page covers how `hordwise host` checks both the settings and the
services themselves.

## Contents

- [Two ways of checking](#two-ways-of-checking)
- [Connect to the services](#connect-to-the-services)
- [Sites, containers and Java](#sites-containers-and-java)
- [Services' TLS settings](#services-tls-settings)
- [Reading the results](#reading-the-results)
- [Limits](#limits)
- [Next](#next)

## Two ways of checking

| | Reading settings | Connecting (`--probe-services`) |
| --- | --- | --- |
| Happens | Always | Only when you ask |
| Systems | Linux, FreeBSD | Linux, FreeBSD, Windows |
| Sees | What the settings say | What the service accepts |
| Stopped services | Yes | No |

## Connect to the services

Hordwise connects to the services listening on the
machine, from the machine itself. Run it as administrator: otherwise Linux does
not name other users' programs, and those are tried only on well-known ports.

It is off by default. Its many short connections appear in logs, and tools such
as fail2ban could block the machine.

### What the report shows

The **listening services** table has a row for each service that answered:

| Port | Program | Service | TLS versions | Post-quantum |
| --- | --- | --- | --- | --- |
| 25 | exim | SMTP (STARTTLS) | TLS 1.3 | Ready |
| 443 | httpd | HTTPS (TLS) | TLS 1.2, TLS 1.3 | Ready |
| 3389 | Unknown program | RDP (TLS) | TLS 1.2, TLS 1.3 | Ready |

The full table also lists the key establishment groups each accepted. If a service
accepted something the policy does not, such as TLS 1.0, the findings under the
table say what and why, and the software tables mark it *non-compliant*.

### What is connected to

Hordwise connects only to ports and programs known to speak TLS: web, mail, directory, database,
file transfer and messaging services, RustDesk, AnyDesk, NoMachine, and Windows' Remote Desktop and HTTPS.
Other ports are listed as not checked.

SSH is judged from [its settings](machine-ssh.md). Services that listen only on
this machine (`127.0.0.1`), and UDP services, are not checked.

QEMU's virtual machine screens (SPICE) are checked on ports 5900 to 5999, and on 61000 to 61999, where Proxmox has them
even on `127.0.0.1`. Its other ports are left alone, as connecting to one for debuggers pauses the virtual machine.

### Care with databases

MySQL and MariaDB block an address after many broken-off connections, by
default 100. Two scans can reach that.

| Database | What happens |
| --- | --- |
| On this machine, listening on loopback | Checked in full (it never blocks loopback). |
| Bound to one network address | Left alone. |
| Port 3306 used by anything else, such as Docker | Left alone. |

On every other port, Hordwise first connects once and waits up to two seconds
for a greeting. A database behind a proxy, or on an unusual port, greets first
and is then left alone.

## Sites, containers and Java

### Several sites on one port

One web server port can serve many sites, each with its own settings. The
client picks one by sending its name. Hordwise tries the machine's own name,
then the other names it can find:

| Found in | Names used |
| --- | --- |
| nginx, Apache | `server_name`, `ServerName`, `ServerAlias` |
| Caddy, HAProxy | Caddyfile addresses; `ssl_fc_sni` and `req.ssl_sni` rules, and `crt-list` files |
| Traefik, Envoy | `Host()`, `HostSNI()` rules (files, Docker labels); `server_names` |
| Prosody, ejabberd | The chat domains: `VirtualHost`, `Component`; `hosts` |
| Certificates | The names each service's certificate lists |
| Windows | IIS and HTTP.sys bindings that use SNI (server name indication) |

It tries up to ten names a port. A site that answers differently has a
row, marked *for NAME*, and counts towards the answer. Wildcards, patterns,
variables and IP addresses cannot be sent, and are listed as skipped.

A chat (XMPP) server can be checked only when a domain is found this way, as it answers
only for its own domains. Hordwise checks ports 5222, 5223 and 5269: a chat server
on another port is listed as not checked.

### Services in containers

On Linux, as root, Hordwise checks the services in running containers too,
with their own settings files. They are marked *in CONTAINER*.

Their [TLS settings](#services-tls-settings) are read as well, with or without
`--probe-services`. The report can then name the line at fault.

In Kubernetes, Traefik's TLS options can also be `TLSOption` resources, kept in the cluster. Hordwise does not read them. If a Traefik
there accepts no ML-KEM and no file says why, the report says how to list them.

A container usually has a network of its own. Hordwise connects to its
services from inside that network:

- The scan can only reach what the container itself can. A container
  cannot point it at another machine by showing that machine's address.
- Containers the machine has no route to are checked too.
- For a service open on every address, the address shown is `127.0.0.1`: the
  container's own loopback.

Hordwise runs nothing in the container, and changes nothing there.

Without root, Hordwise cannot enter a container's network, and lists its
services as not checked.

### Java servers

To the system, every Java program is just `java`. Hordwise reads the command
line of those that listen, to tell which server it is. It keeps only the kind
of server and its folder, as a command line can hold passwords.

| Server | Ports checked | Settings read for host names |
| --- | --- | --- |
| Tomcat | Yes | `server.xml` |
| Jetty | Yes | `start.ini`, `start.d/*.ini` |
| WildFly | Yes | `standalone.xml` |
| Spring Boot | Yes | `application.properties` or `.yml` |
| Quarkus, including Keycloak | Yes | `application.properties`, `keycloak.conf` |
| Elasticsearch, OpenSearch | Yes | None yet |

Other Java programs, such as Kafka, are not connected to, but they are
listed (see below).

### Java programs in the software tables

Every running Java program has a row in the **Programs** table, not only the
servers above. A Java program has no TLS code of its own: it uses the Java it
runs on. Its row shows that Java's answer and says so, and Hordwise does not
count it again. Three programs on one old Java are one finding, not four.
The Java's own row, in **Runtimes**, names the programs in its IN USE BY
column.

Hordwise names a program the way a person would, using the first of these
that works:

| Name from | Example |
| --- | --- |
| A server it knows (the table above) | Tomcat |
| The product name in the manifest of the program's own jar | Apache Kafka |
| The jar's file name, without its version | `payroll-service` |
| The class it starts from | `com.example.App` |

The row's reason says which gave the name, and its PATH column shows the jar.
It never uses the title of a library on the class path: `ant-jsch.jar` is
titled *Apache Ant*, which names the library, not the program. Reading other
users' programs needs root, as for every running program.

**Certificate files.** These servers can also take their certificate from a PEM
file, as Keycloak's `https-certificate-file` does. Hordwise reads the host names
in it. No password is needed for that.

**Keystore passwords.** To read the host names in a server's certificates,
Hordwise opens the keystore with the password written in that server's own
settings. It never guesses one. The password stays in memory and is not saved.

A password held in a credential store, a vault, a variable or a scrambled form
(other than Jetty's `OBF:`) is not read, and the keystore stays closed. A
WildFly JKS keystore can still be read, as its certificates need no password.

A Java server behind a proxy usually serves plain HTTP, and that port is
reported as not TLS.

## Services' TLS settings

These are read on Linux and FreeBSD, whether or not the service is running. On Linux,
as root, Hordwise also reads them for the services that run in containers.

| Service | Settings read |
| --- | --- |
| nginx | `ssl_protocols`, `ssl_ecdh_curve`, `ssl_ciphers`, `ssl_conf_command`; for the servers behind it, those after `proxy_`, `grpc_` or `uwsgi_` |
| Apache | `SSLProtocol`, `SSLCipherSuite`, `SSLOpenSSLConfCmd` |
| PostgreSQL | `ssl_ecdh_curve` or `ssl_groups`, `ssl_min_protocol_version`, `ssl_max_protocol_version`, `ssl_ciphers` |
| MariaDB, MySQL | `tls_version`, `tls_kex`, `force_pqc`, `ssl_cipher`, `tls_ciphersuites`; for MySQL's other ports `mysqlx_tls_kex`, `admin_tls_version` and the like; for a replica `replication_tls_kex`; for a replication group `group_replication_tls_kex` and `group_replication_recovery_tls_version` |
| Postfix | `tls_eecdh_auto_curves`, `tls_ffdhe_auto_groups`, and `smtpd_tls_`, `smtp_tls_`, `lmtp_tls_` and `tlsproxy_tls_` with `protocols`, `ciphers` or `exclude_ciphers` (also `mandatory_`), `tls_high_cipherlist`, `tls_medium_cipherlist`, in `main.cf` and `master.cf`; `protocols` in `smtp_tls_policy_maps` |
| Dovecot | `ssl_curve_list`, `ssl_min_protocol`, `ssl_cipher_list`, `ssl_cipher_suites` |
| HAProxy | For its clients, `ssl-default-bind-` options and those on `bind` lines. For the servers behind it, `ssl-default-server-` options and those on `default-server`, `server`, `server-template` and `peer` lines. |
| Exim | `tls_eccurve`, `openssl_options`, `tls_require_ciphers`, also in transports |
| ProFTPD | `TLSECDHCurve`, `TLSProtocol`, `TLSCipherSuite` |
| vsftpd | `ssl_ciphers`, `ssl_ciphersuites` and the version switches |
| OpenLDAP | `TLSECName`, `TLSProtocolMin`, `TLSCipherSuite` |
| OpenVPN, servers and clients | `tls-groups`, `tls-version-min`, `tls-version-max`, `tls-cipher`, `tls-ciphersuites` |
| lighttpd | `ssl.openssl.ssl-conf-cmd`, `ssl.cipher-list` |
| Squid | `options`, `tls-dh`, `tls-min-version` and `cipher` on `https_port` lines, and on `http_port` lines with `ssl-bump` |
| Redis, Valkey | `tls-protocols`, `tls-groups`, `tls-ciphers`, `tls-ciphersuites` |
| coturn | `ec-curve-name`, `cipher-list` |
| Caddy | `curves`, `protocols` and `ciphers` in `tls` blocks of the Caddyfile. For the servers behind it, `tls_curves`. The same in a running Caddy's JSON. |
| Traefik | `curvePreferences`, `minVersion`, `maxVersion` and `cipherSuites` of the TLS options, in YAML and TOML. For the servers behind it, the same in `serversTransports`. |
| Envoy | `ecdh_curves`, `tls_minimum_protocol_version`, `tls_maximum_protocol_version`, `cipher_suites` and `compliance_policies` of its listeners and clusters; for HTTP/3 see below |
| MongoDB | `net.tls.disabledProtocols`, `opensslCipherConfig`, `opensslCipherSuiteConfig` |
| RabbitMQ | `ssl_options.versions`, `ssl_options.supported_groups`, `ssl.versions` of `management`, `prometheus`, `web_mqtt`, `web_stomp` |
| Prosody | `curveslist`, `protocol`, `options`, `ciphers` and `ciphersuites` in `ssl` tables, and in those of one kind of port, such as `https_ssl` |
| ejabberd | `c2s_protocol_options`, `s2s_protocol_options`, `c2s_ciphers`, `s2s_ciphers`, `protocol_options` and `ciphers` of its listeners |
| Samba, as a domain controller | `tls priority` |
| CUPS, servers and clients | `SSLOptions` |
| stunnel, servers and clients | `curves`, `sslVersion`, `sslVersionMin`, `sslVersionMax`, `ciphers`, `ciphersuites`, and `options` and `config` lines about versions |

A setting that switches TLS 1.3 off, or leaves no ML-KEM group, counts against
the machine. The report names the file and line, and what to change.

Every setting read has a row in the **Settings** table under **TLS**.
Those that count against the machine come first, with the reason and
fix. One that leaves nothing classical, even in TLS 1.2,
says *PQ only*, and the rest *no effect seen*. A
[weak cipher list](policies.md#cipher-lists-in-services-settings) is named there.

**Adding an ML-KEM name needs OpenSSL 3.5 or later.** With an older one,
some do not start. Removing the line, where offered, is safer. Caddy, Traefik and Envoy do not
use OpenSSL: they know the name from Caddy 2.10, Traefik 3.5 and Envoy 1.33.

**A service can be told where its settings are when it starts.** Hordwise follows
this for running copies of the services with
[these options](machine-scans.md#settings-given-to-running-programs). Seeing
another user's needs root. Caddy and Traefik also read a file in the folder they start in, and
Caddy's `--resume` what it last saved. Redis and Valkey hide the name, but their systemd
unit or container gives it.

### Exceptions to know

Without a setting, most servers use their library's list. These differ:

| Server | What to do |
| --- | --- |
| nginx before 1.23.4 | Add `ssl_protocols`, or it may not offer TLS 1.3 (Red Hat's packages do), and `proxy_ssl_protocols`. |
| PostgreSQL before 18 | Upgrade, then set `ssl_groups`. |
| PostgreSQL 18 | Set `ssl_groups = 'X25519MLKEM768:SecP256r1MLKEM768:prime256v1'`. |
| MySQL 8 and 9 | Upgrade to 26.7 or later: they have no setting for this. |
| MySQL group replication over XCom | XCom has no ML-KEM. From 26.7, use MySQL's own connections instead: `group_replication_communication_stack = MYSQL`. |
| RabbitMQ on Erlang before 28.3, or on one built with OpenSSL before 3.5 | Run it on Erlang 29 or later, built with OpenSSL 3.5 or later. RabbitMQ uses Erlang's own TLS library. |
| Envoy before 1.40 | Upgrade, or from 1.33 set `ecdh_curves: [X25519MLKEM768, X25519, P-256]`. |
| Envoy, for the servers behind it | Set `tls_maximum_protocol_version: TLSv1_3` in the cluster: before 1.41, its own highest is TLS 1.2. |
| Envoy's HTTP/3 before 1.39 | Upgrade: it has no ML-KEM, whatever `ecdh_curves` says. Later releases have it; from 1.41 the settings decide, for clients only. |
| Postfix 3.10 | Its own list has no ML-KEM. Set `tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1`. |
| Postfix before 3.10 | Upgrade to 3.11 or later, whose own list has ML-KEM. |
| Exim | **Never put an ML-KEM name in `tls_eccurve`**: every connection then fails. Remove the line, or set `auto`. |
| vsftpd | Only switching TLS 1.3 off matters; there is no setting for groups. |
| coturn | Remove `ec-curve-name`: whatever it says, coturn then uses classical key establishment only. |
| Prosody | Its own list has no ML-KEM in 13.0. Set `curveslist = { "X25519MLKEM768", "X25519", "P-256", "P-384" }` in the global `ssl` table. |
| Samba, as a domain controller | Its directory (LDAP) uses GnuTLS's `NORMAL` set, which has no ML-KEM. Set `tls priority = NORMAL:-VERS-SSL3.0:+GROUP-X25519-MLKEM768`, if its GnuTLS is 3.8.8 or later and built with ML-KEM. |
| CUPS built with GnuTLS | `SSLOptions NoSystem` leaves the crypto policy for the same `NORMAL` set. Take `NoSystem` out. |
| Exim built with GnuTLS (Debian, Ubuntu) | Without `tls_require_ciphers` it uses `NORMAL` too. Nothing cures it yet: their GnuTLS has no ML-KEM. |
| stunnel | Its own list has no ML-KEM in older releases (5.72 has none, 5.82 does). Set `curves = X25519MLKEM768:X25519:P-256`. |

In Postfix from 3.6.17, 3.7.13, 3.8.8 and 3.9.2, both lists empty also work.

### Which settings count

- **nginx and Apache: several sites on one port share the key establishment groups of the
  first (default) site.** A group list in any other site does nothing, good or
  bad: set it in the default site or for all. nginx before 1.29.2 also takes
  `ssl_protocols` from the default site only.
- **HAProxy ignores `no-tlsv13` beside `ssl-min-ver`, `ssl-max-ver` or `force-tlsv…`,**
  leaving TLS 1.3 on.
- **lighttpd's `ssl-conf-cmd` for one port replaces the whole list for all ports.**
  Use `+=` to add instead.
- The report says *has no effect* for an unused setting.
- A database open only to its own machine is listed but does not count.
- PostgreSQL counts only with `ssl = on`. Its version needs root.
- **A classical name in `tls_kex` beside MySQL's `force_pqc` leaves MySQL with no TLS at
  all.** A name it does not know, such as `x25519` or `SecP256r1MLKEM768`, does the same.
  `force_pqc` still lets unencrypted connections in: `require_secure_transport = ON`
  stops them.
- MySQL's second port, 33060 (the X Protocol), is open to every address unless
  `mysqlx_bind_address` limits it, **even if `bind_address` is `127.0.0.1`**. If unused,
  close it with `mysqlx = 0`.
- MySQL's settings made with the SQL command `SET PERSIST` win over `my.cnf`. Hordwise
  reads them, with root. Use `RESET PERSIST tls_version`, then restart.
- Settings for the servers behind a proxy count unless all are on this
  machine.
- Postfix counts if it uses TLS to receive **or** to send mail. Where TLS must be used,
  only the `_mandatory_` settings count.
- **For post-quantum only, Postfix 3.10 needs** `tls_ffdhe_auto_groups` empty, and TLS 1.3 alone or `kRSA, kDHE` excluded.
- OpenLDAP with GnuTLS has no setting for groups.

## Reading the results

Each service counts towards the machine's TLS answer. For one not
ready, the report names the cause:

| Cause | What to do |
| --- | --- |
| A named setting | Follow the advice. |
| Its settings or the service itself | The library supports ML-KEM: check them, or upgrade the service. |
| The library | Upgrade it. |
| Unknown | The library was not identified, or several differ. |

A Java server's cause is its Java: a version without ML-KEM, or
FIPS mode. All that a service accepts is judged by your
[policy](policies.md), and failures listed under the table.

## Limits

- **A site whose name is not found is not tried.**
- **A service that refuses every known name** is not checked.
- **Settings are matched to ports for nginx, Apache, HAProxy, Caddy and lighttpd only.**
  Elsewhere every setting counts, even an overridden one.
- **Settings files are looked for in their usual places,** and those of
  Docker's official images. Others are missed, unless found as above.
- **Envoy's settings from a control plane** (as in a service mesh) are not read.
- **Some sites are not found:** from Traefik's Podman, Swarm or
  Kubernetes settings, Envoy's control plane, HAProxy pattern files (`-f`), and
  some one-line or brace-less Caddyfiles.
- **A port open only inside a container** is not checked.
- **Connecting stops after 20 minutes.** Services left then are listed as not checked.
- **Settings of a program that an ordinary user started** replace nothing.

To check from another machine, scan it over the network, giving the
site's name with `--sni NAME`.

## Next

- [Scan this machine](machine-scans.md): run the scan and read the summary.
- [TLS libraries, Java and Windows](machine-software.md): what services are built
  on.
- [Scanning services](service-scans.md): check from the outside.
