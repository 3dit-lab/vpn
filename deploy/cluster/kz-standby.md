# KZ-1 standby

KZ-1 is a voting etcd member on the private cluster WireGuard network. The voting set is FI-1, FI-2, EE-1 and KZ-1. Three votes are required. Check all endpoints before adding, removing or restarting members.

The KZ-1 Patroni unit runs under Podman and joins the existing PostgreSQL cluster using its replication account. The primary and its failover candidates need a pg_hba rule allowing this account from the KZ-1 cluster address. The portal account also needs access from that address. Keep both PostgreSQL and the Patroni API restricted to the cluster network.

KZ-1 starts as an asynchronous standby with promotion disabled. Check replication lag and host capacity before changing these tags. The active PostgreSQL leader remains the write target of the portal.

Install the shared portal code under `/opt/vpn-portal-shared`, with a Python virtual environment including Flask, Gunicorn and psycopg. Install `vpn-portal-kz.service` and provide the three environment files it declares. The base file contains session configuration, the shared file contains the PostgreSQL DSN and shared VPN configuration, and the features file contains production portal flags. Provision them through an authenticated channel and keep them root-owned with mode 0600. The portal instance uses separate state and log directories and listens on `127.0.0.1:8082`.

Verify `/healthz` and `/` locally with the portal host and HTTPS forwarded headers. The health endpoint queries the writable shared database. Verify the KZ-1 replica separately through Patroni's `/replica` endpoint and check replay lag in `/cluster`.

## Public HTTPS standby

Render `nginx-kz-portal.conf` with the current primary and secondary ingress IPv4 addresses. Install it as the KZ-1 portal virtual host and copy `nginx-kz-portal.inc` to `/etc/nginx/vpn-portal-kz.inc`. The app uses the local shared portal process; downloads under `/apps/` use the existing mirrors. Sync the certificate with `sync-portal-tls.sh kz-1` using the existing restricted TLS export key, then enable `pm-vpn-portal-tls@kz-1.timer`. Check the HTTPS health endpoint from another network before updating DNS.

Run `install-kz-portal-dns.sh <KZ-1 IPv4> --nameserver <name> ...` on each serving authoritative DNS host, one at a time. Use the same nameserver list on these hosts. The standby is selected only when every primary fails the HTTPS health probe. The probes check the certificate, HTTP status and application response. A recovered primary takes precedence. Cached answers may persist for their configured TTL. WireGuard has its own DNS target list.

On an authority with no WireGuard list, pass `--wireguard-from <working authority config>` to seed that list without modifying existing WireGuard targets elsewhere.

`test-kz-portal-failover.py` starts an isolated DNS process and varies the health of a TLS fixture while using the real KZ-1 HTTPS endpoint for standby. It exercises normal resolution, failover and failback without interrupting the public service. The test takes the daemon path, portal zone, standby IPv4, and paths to the test server's certificate and key.
