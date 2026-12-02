# tecvoz-foss

Self-hosted replacement for the P2P (NAT traversal) server that TVT-based DVR/NVR viewer apps use to
reach a recorder by its serial number. The vendor's server went offline, so the app can no longer find
recorders remotely. This project re-implements that server from a protocol analysis ([NOTES.md](NOTES.md)).

- `natserver.py`: the P2P server (HTTP server list + the vendor's reliable-UDP + XML commands).
- `dnsserver.py`: public DNS server that points the vendor's hostname at your `natserver.py` and
  resolves everything else normally, so users only have to set their recorder's and phone's DNS.

Python 3.8+, standard library only. No vendor code, binaries or logos are included.

## Public instance

You can skip self-hosting and point at the instance I run. It is a best-effort public
resolver with no uptime guarantee; run your own (below) if you need reliability.

- **Recorder:** set both Preferred and Alternate DNS to `35.209.174.223`.
- **iPhone:** open `https://tecvoz-foss.hny.scopesafety.org` and install the DNS profile.
- **Android:** Settings, Network & internet, Private DNS, hostname `tecvoz-foss.hny.scopesafety.org`.

It only redirects `admtecvozp2p.com.br` (and its subdomains) to the replacement server and
forwards every other lookup to `8.8.8.8` unchanged.

A public `natserver.py` will broker a connection to any recorder that is registered with it and whose serial
someone knows (the recorder's own login still guards the video, same as the vendor server did). If you run
your own instance for a fixed set of recorders, set `NAT_ALLOW_SNS` to their serials so it ignores lookups
for anything else.

> **Status: work in progress.** The real app connects to `natserver.py`, completes the handshake and
> looks up a recorder. Recorder registration/modify and the full connection broker — P2P hole-punch
> rendezvous and the TCP relay datapath — are implemented from firmware analysis and covered by tests.
> Not yet confirmed end to end against a real recorder carrying live video; some reply tag spellings are
> taken from a naming convention rather than a packet capture (see [NOTES.md](NOTES.md)).

## Quick configuration

You need a Linux server with a public IP address (any small VM works) and the recorder's network settings.

### 1. Open the ports

| Port | Protocol | Used by |
|---|---|---|
| 80 | TCP | server list (`natserver.py`) |
| 8989 | UDP | signalling / P2P rendezvous (`natserver.py`) |
| 8988 | TCP | relay datapath, when P2P can't punch through (`natserver.py`) |
| 53 | UDP + TCP | DNS (`dnsserver.py`) |
| 853 | TCP | DNS over TLS for phones (`dnsserver.py`, optional) |

Google Cloud example:
```bash
gcloud compute firewall-rules create p2p-server --allow tcp:80,udp:8989,tcp:8988,udp:53,tcp:53,tcp:853 --target-tags p2p-server
```
Then add the `p2p-server` network tag to the VM, and reserve a static external IP for it so the address
you configure on the recorder never changes.

### 2. Run the servers

Replace `SERVER_IP` with the server's public IP.

```bash
sudo NAT_PUBLIC_IP=SERVER_IP python3 natserver.py
```

```bash
sudo OVERRIDE_IP=SERVER_IP python3 dnsserver.py
```

`dnsserver.py` is a public resolver: it answers the vendor hostname with `SERVER_IP` and forwards
everything else to `8.8.8.8`, for anyone. Open resolvers get abused for DDoS amplification, so it is
hardened:
- UDP is rate limited per source IP (`RATE`/`BURST`, default 20/s with a burst of 100); excess queries are
  dropped silently. That is far more than a recorder or phone needs.
- UDP answers larger than 512 bytes are replaced by a truncated reply; clients retry over TCP, which
  can't be spoofed. `ANY` queries are refused.

To keep them running after reboot, create `/etc/systemd/system/natserver.service`:
```ini
[Unit]
Description=P2P NAT server
After=network-online.target

[Service]
Environment=NAT_PUBLIC_IP=SERVER_IP
ExecStart=/usr/bin/python3 /opt/tecvoz-foss/natserver.py
Restart=always

[Install]
WantedBy=multi-user.target
```
Do the same for `dnsserver.py` (with `OVERRIDE_IP`), then
`sudo systemctl enable --now natserver dnsserver`.

### 3. Point the recorder at it

In the recorder's menu, open the network settings (TCP/IP), switch from DHCP to a manual/static
configuration if the DNS fields are locked, and set:

- Preferred DNS: `SERVER_IP`
- Alternate DNS: `SERVER_IP` too (some embedded resolvers ask both servers, and a public resolver as the
  second one could hand out the vendor's dead address)

### 4. Point the phone at it (DNS over TLS)

The app looks up the same hostname. Android's **Private DNS** setting works on Wi-Fi and mobile data, but
needs a hostname with a TLS certificate:

1. Create a DNS record at your domain: `p2p.example.org  A  SERVER_IP`.
2. Get a certificate. `natserver.py` answers Let's Encrypt challenges from `ACME_DIR`, so it can keep port 80:
   ```bash
   sudo mkdir -p /var/lib/acme && echo ACME_DIR=/var/lib/acme | sudo tee -a /etc/tecvoz-foss.env
   sudo systemctl restart natserver
   sudo certbot certonly --webroot -w /var/lib/acme -d p2p.example.org --deploy-hook "systemctl restart dnsserver"
   ```
3. Give the certificate to `dnsserver` with `/etc/systemd/system/dnsserver.service.d/dot.conf`:
   ```ini
   [Service]
   LoadCredential=dot.crt:/etc/letsencrypt/live/p2p.example.org/fullchain.pem
   LoadCredential=dot.key:/etc/letsencrypt/live/p2p.example.org/privkey.pem
   Environment=DOT_CERT=dot.crt DOT_KEY=dot.key
   ```
   then `sudo systemctl daemon-reload && sudo systemctl restart dnsserver` and open TCP 853.
4. On the phone: Settings, Network & internet, Private DNS, "Private DNS provider hostname":
   `p2p.example.org`.

For iPhone, use the profile below. Without a domain, set the Wi-Fi DNS to `SERVER_IP` instead (that Wi-Fi
network only).

### 5. Phone setup page and iPhone DNS profile (optional)

`web/` has a setup page and `dns.mobileconfig`, an iOS 14+ profile that works on Wi-Fi and mobile data. The
profile uses your server only for `admtecvozp2p.com.br` and its subdomains. If you change `OVERRIDE_NAMES`,
update `SupplementalMatchDomains` in the profile too. Android has no equivalent profile, so the page gives
the Private DNS hostname to copy, and Android sends all its lookups to your server.

Finish step 4 first (the profile needs DNS over TLS), then fill in your hostname and IP:
```bash
sudo mkdir -p /var/www/tecvoz-foss && sudo cp web/* /var/www/tecvoz-foss/
sudo sed -i 's/DOT_HOST/p2p.example.org/g; s/SERVER_IP/203.0.113.7/g' /var/www/tecvoz-foss/*
```
Serve it over HTTPS (open TCP 443). Example `/etc/caddy/Caddyfile`, leaving port 80 to `natserver.py`:
```
{
	auto_https disable_redirects
	http_port 8081
}

p2p.example.org {
	tls {
		issuer acme {
			disable_http_challenge
		}
	}
	root * /var/www/tecvoz-foss
	header /dns.mobileconfig Content-Type application/x-apple-aspen-config
	file_server
}
```
Then open `https://p2p.example.org` on the phone. The profile is unsigned, so iOS shows "Not Signed".

## Configuration reference

| Variable | Default | Meaning |
|---|---|---|
| `NAT_PUBLIC_IP` | `127.0.0.1` | IP `natserver.py` hands to apps and recorders |
| `NAT_PORT` | `8989` | UDP port for signalling / P2P rendezvous |
| `NAT_HTTP_PORT` | `80` | TCP port for the server list |
| `NAT_RELAY_PORT` | `8988` | TCP port for the relay datapath |
| `NAT_ALLOW_SNS` | empty | comma-separated serials allowed to be brokered; empty = any registered recorder |
| `OVERRIDE_IP` | `127.0.0.1` | IP returned for the vendor hostname |
| `OVERRIDE_NAMES` | `admtecvozp2p.com.br,www.admtecvozp2p.com.br` | hostnames to redirect |
| `UPSTREAM`, `UPSTREAM_PORT` | `8.8.8.8`, `53` | DNS server for forwarded lookups |
| `RATE`, `BURST` | `20`, `100` | UDP queries per second per source IP, and burst size |
| `DNS_PORT` | `53` | DNS port |
| `ACME_DIR` | empty | certbot `--webroot` directory served at `/.well-known/acme-challenge/` |
| `DOT_CERT`, `DOT_KEY` | empty | certificate and key for DNS over TLS (relative names are read from systemd credentials) |
| `DOT_PORT` | `853` | DNS-over-TLS port |
| `DNS_BIND` | `0.0.0.0` | address to bind; on systems where systemd-resolved holds `127.0.0.53:53`, use the NIC address (e.g. `10.128.0.4`) |

## Tests

```bash
python3 test_natserver.py && python3 test_dnsserver.py
```

## Legal

Independent project, not affiliated with or endorsed by Tecvoz or TVT. Product names are used only to
describe compatibility and belong to their owners. The protocol was analysed solely for interoperability
with hardware the author owns.
