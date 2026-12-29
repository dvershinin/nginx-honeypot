# nginx-honeypot

NGINX honeypot with lots of honey for "flies". 

> [!IMPORTANT]
> This repository builds upon the popular article [NGINX honeypot – the easiest and fastest way to block bots!](https://www.getpagespeed.com/server-setup/security/nginx-honeypot-the-easiest-and-fastest-way-to-block-bots)
> and is compatible with the RHEL-based distributions.

## What is honey?

The unwanted requests which are no good for a well-maintained LEMP stack website.
You [don't host phpMyAdmin](https://www.getpagespeed.com/server-setup/security/stop-installing-phpmyadmin) or other junk on your server.
All these requests come from bots, not from you, and allow early detection and very proactive blocking
in order to reduce server load and logs noise.

Honey also covers query-string exploit probes, matched against the raw `$request_uri`, e.g. the
WordPress template-hierarchy LFI `/?page_id=1&pagename=templates%252f..%252f…pearcmd` and other
`pearcmd` / `allow_url_include` / `php://input` attempts. Plain `?pagename=` / `?page_id=` requests are untouched.

Honey is at `honeypot/honey.conf`.

## Install

### From the GetPageSpeed repository (RPM)

On RHEL / CentOS / AlmaLinux / Rocky / Amazon Linux:

```bash
sudo dnf install nginx-honeypot   # yum on EL7
```

The package is **config-only** - it depends on nothing but `nginx`. It drops the honey
list and NGINX snippets into `/etc/nginx/honeypot/` and also ships the optional ban
tooling, which stays dormant unless you opt into the free fcgiwrap path below.

### Manual

Copy the `honeypot` directory to `/etc/nginx/honeypot`. For the free ban path, also
install `libexec/block-ip.cgi` and `sbin/block-ip.sh` (mode 0755).

## Wiring (detection only)

Out of the box the honeypot just **detects** bot-bait requests and returns `410 Gone` -
pure NGINX config, no firewall, no extra packages.

* Auto-load the honey map:

```bash
ln -s /etc/nginx/honeypot/honey.conf /etc/nginx/conf.d/honey.conf
```

* In each `server {}` block:

```nginx
include honeypot/server.conf;
```

That's it. Bots probing `/wp-includes/...`, `/.env`, phpMyAdmin and friends get a 410,
and your logs and app stay quiet.

## Optional: ban the offending IP

To go beyond detection and **ban** the source IP, include ONE of the ban variants in your
`server {}` block *instead of* `server.conf`. Pick the free path or the Pro path.

### Free: fcgiwrap + ipset

```nginx
include honeypot/server-ban-fcgiwrap.conf;
```

A 410 hit is handed to a fcgiwrap CGI that runs `block-ip.sh` (via `sudo`) to add the IP
to the `honeypot4` / `honeypot6` ipsets, so the kernel drops all further packets. One-time
setup:

```bash
# 1. ipsets + DROP rule, wrapped behind firewalld:
sudo /usr/libexec/nginx-honeypot/setup-firewalld.sh
# (raw iptables host with no firewalld? use init-firewall.sh instead.)

# 2. run fcgiwrap as the nginx user (socket: /run/fcgiwrap/fcgiwrap-nginx.sock)
sudo dnf install fcgiwrap ipset conntrack-tools nftables
sudo systemctl enable --now fcgiwrap@nginx.socket
```

`block-ip.sh` auto-detects the active firewall backend (legacy ipset / firewalld /
raw nftables) and dispatches accordingly, so the same script works on EL7-EL10 and on
hand-rolled iptables/nftables hosts. See **Which backend does my distro use?** below.

The CGI needs `sudo` rights for the ban script (the RPM ships this as
`/etc/sudoers.d/nginx-honeypot`):

```
Defaults!/usr/libexec/nginx-honeypot/block-ip.sh env_keep=REMOTE_ADDR
nginx ALL=(ALL) NOPASSWD: /usr/libexec/nginx-honeypot/block-ip.sh
```

Edit `/etc/nginx/honeypot/trusted-ips.conf` to whitelist IPs that must never be banned.

#### Which backend does my distro use?

| Distro                                 | firewalld default  | Recommended setup                     | `block-ip.sh` path           |
|----------------------------------------|--------------------|---------------------------------------|------------------------------|
| RHEL/CentOS/Rocky/Alma 7-9, Amazon 2/2023 | `iptables`     | `setup-firewalld.sh`                  | legacy ipset (~2 ms)         |
| RHEL/Rocky/Alma 10                     | `nftables`         | `setup-firewalld.sh`                  | firewall-cmd (~500 ms)       |
| Fedora 41+                             | `nftables`         | `setup-firewalld.sh`                  | firewall-cmd (~500 ms)       |
| Hand-rolled iptables (no firewalld)    | n/a                | `init-firewall.sh`                    | legacy ipset (~2 ms)         |
| Hand-rolled nftables (no firewalld)    | n/a                | `nft add table; nft add set ...`      | nft direct                   |

On EL10 (and any host where firewalld is on the `nftables` backend), the ipsets created
by `setup-firewalld.sh` live **inside firewalld's own nft table**, not as kernel ipsets -
so `block-ip.sh` routes through `firewall-cmd` to add entries. That path is correct but
~250x slower than the legacy ipset call. For high-traffic EL10 hosts, the **Pro
`nginx-module-nftset-access` path** below bypasses fcgiwrap entirely and is the
recommended production option.

### Pro: kernel-level ban with `nftset-access` (recommended)

```nginx
include honeypot/server-ban-nftset.conf;
```

With the
[`nginx-module-nftset-access`](https://nginx-extras.getpagespeed.com/modules/nftset-access/)
module (GetPageSpeed NGINX Extras, **Pro plan**) the whole fcgiwrap / CGI / `sudo` chain
collapses into a **single directive** - NGINX adds the offending IP straight into an
nftables set and returns 410:

```nginx
location @honeypot {
    nftset_autoadd filter:honeypot timeout=86400 status=410;
}
```

One-time nftables prep (IPv4 shown; mirror with the `ip6` table and `ipv6_addr` type for
IPv6):

```bash
dnf install nginx-module-nftset-access          # Pro plan
nft add table ip filter
nft add set ip filter honeypot '{ type ipv4_addr; flags timeout; }'
nft add chain ip filter input '{ type filter hook input priority 0; }'
nft add rule ip filter input ip saddr @honeypot drop
```

No fcgiwrap, no CGI, no `sudo`, no shell script; the ban is applied in microseconds from
inside NGINX, IPv4/IPv6 is auto-detected, and `timeout` expires bans automatically. The
module needs `CAP_NET_ADMIN` (its `selinux` subpackage grants this automatically) and
NGINX built `--with-compat` (GetPageSpeed NGINX is).

### Network mode: report trap hits to a central server

`server-ban-nftset-network.conf` is the Pro path plus an event log: each trap hit becomes one
JSON line in `/var/log/nginx/honeypot-events.log`, and `nginx-honeypot-report.timer` ships new
lines to the central server every minute. As shipped it only observes. The set has no drop
rule, so visitors see no change.

```nginx
# http {}
include honeypot/log-format-network.conf;
# server {}
include honeypot/server-ban-nftset-network.conf;
```

```bash
nft add table ip gps_honeypot
nft add set ip gps_honeypot detected '{ type ipv4_addr; flags timeout; }'
nft add table ip6 gps_honeypot
nft add set ip6 gps_honeypot detected '{ type ipv6_addr; flags timeout; }'
install -m 0600 /dev/null /etc/nginx/honeypot/report.env   # REPORT_URL=https://...
install -m 0600 /dev/null /etc/nginx/honeypot/report.curl  # header = "Authorization: Bearer <token>"
systemctl enable --now nginx-honeypot-report.timer
```

The reporter only needs the event log, not the module. A server that bans through fcgiwrap can
report too. Mark the requests the trap handler answered, and log those at server level, next to
the server's own `access_log`:

```nginx
# http {}
include honeypot/log-format-network.conf;
map $upstream_addr $honeypot_hit {
    default 0;
    "~unix:/run/fcgiwrap/fcgiwrap-nginx\.sock$" 1;
}
# server {}
access_log /var/log/nginx/honeypot-events.log honeypot_event if=$honeypot_hit;
```

Keep it out of the trap location: an `access_log` there replaces the server's own log for trap
hits, and anything that reads those lines (fail2ban, statistics) stops seeing them. A server
that has `access_log off;` needs the line instead of it, because `off` cancels every
`access_log` of its level.

#### Failed SSH logins

`nginx-honeypot-report-ssh.timer` reports failed SSH logins to the same server, with the same
two config files. It reads new `sshd` entries from the journal every minute and sends one total
per address and UTC day:

```json
{"kind":"ssh","client":"203.0.113.7","day":"2026-12-31","failures":17}
```

- A failure is a failed authentication attempt, or a connection `sshd` turned away without one
  (unknown or disallowed user).
- The address is taken from the fixed end of the log line, so a crafted user name cannot point
  at someone else.
- An address with an accepted login in the last 30 days is never reported, by either reporter.
  The first run learns those addresses from `/var/log/secure*`.

```bash
systemctl enable --now nginx-honeypot-report-ssh.timer
```

## Contributions

Contributions are welcome! Please open an issue or submit a pull request with your improvements.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE.md) file for details.

## TODO

* More honey
