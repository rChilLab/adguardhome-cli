# adguardhome-cli

DNS client for UniFi gateways and a self-hosted [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome) (AGH), comparable to the NextDNS CLI. It forwards queries from dnsmasq to AGH over DoH, reports the IP of each client, and falls back to Quad9 if AGH is down. It only uses the Go standard library.

> **Unofficial project.** It is not made, endorsed or supported by AdGuard, NextDNS, Ubiquiti or Quad9. All names and trademarks belong to their owners. It changes how DNS works on your gateway. Use it at your own risk, without any warranty.
>
> UniFi OS does not officially support this kind of integration. A firmware update can change or break it. If you contact Ubiquiti support, run `adguard uninstall` first.

Tested on a UniFi Dream Machine Pro with UniFi OS 6.0.19 and 6.1.13. For other versions and models, see [Compatibility](#compatibility).

Developed with AI assistance.

```text
client -> gateway (dnsmasq) -> adguard -> AdGuard Home (DoH over HTTP in the LAN)
                                  |-> optional: second address of AGH
                                  `-> fallback: Quad9 over DoH
```

## Requirements

On the gateway:

- A UniFi gateway with an arm64 processor and UniFi OS 4.3 or later, see [Compatibility](#compatibility).
- SSH is enabled: in UniFi under **Settings > Control Plane > Console**, check **SSH** and set a password ([Ubiquiti help](https://help.ui.com/hc/en-us/articles/204909374)).
- Content Filtering is disabled in UniFi, because it intercepts DNS queries itself.
- The NextDNS CLI is not installed.

### Requirements in AdGuard Home

- `http.doh.insecure_enabled: true`, so that AGH accepts DoH over HTTP. Do not expose this port to the internet.
- The IP of the gateway in `dns.trusted_proxies`, so that AGH uses the reported client IP. Use the IP of the gateway in the network of AGH.
- The upstreams of AGH must not point to the gateway.

The first two are set in `AdGuardHome.yaml`. Stop AGH before you edit the file, otherwise it overwrites your changes. Only change these lines and keep the rest:

```yaml
http:
  doh:
    insecure_enabled: true
dns:
  trusted_proxies:
    - 127.0.0.0/8
    - ::1/128
    - 192.168.1.1   # IP of the gateway
```

Before AGH 0.107.74, the first setting is called `allow_unencrypted_doh` and is in the `tls` section.

For HTTPS with a host name, see [HTTPS](#https).

## Compatibility

Only combinations marked as tested have been tried on a real device. "Expected" means that the known requirements (arm64 and the dnsmasq directories) should be met, but it has not been confirmed.

| UniFi OS | Status | Reason |
|---|---|---|
| 6.1.13 | **Tested** on the UDM Pro | Updated from 6.0.19, the service kept working. The `adguard` command was missing until 0.9.1, see [Known limitations](#known-limitations) |
| 6.0.19 | **Tested** on the UDM Pro | |
| 4.3 to 6.1, other versions | Expected | Uses the dnsmasq directories that `adguard` needs, [since 4.3](https://github.com/nextdns/nextdns/blob/master/router/ubios/setup.go) |
| 4.2 and older | Not supported | Different dnsmasq directories. `install` aborts without changing dnsmasq |

| Gateway | Status |
|---|---|
| UDM Pro | **Tested** with UniFi OS 6.0.19 and 6.1.13 |
| UDM, UDM SE, UDM Pro Max, UDM Beast | Expected |
| UDR, UDR7, UX7 | Expected |
| UCG Ultra, UCG Max, UCG Fiber | Expected |
| EFG | Expected |
| UXG Lite, UXG Max, UXG Fiber, UXG Enterprise | Expected, but without [names from UniFi](#device-names), because UniFi Network does not run on the gateway. Names from DHCP still work |
| UX, UXG Pro | Unknown |
| USG, USG Pro | Not supported, they do not run UniFi OS |

The version of UniFi OS is shown by `ubnt-device-info firmware`. To try another combination without touching the UniFi dnsmasq, follow the [manual installation](#manual-installation), but replace the last line with this test of a single network:

```sh
./adguard config set agh-url=http://<AGH IP>:<PORT>
./adguard trial br0
```

If it works or fails for you, please [open an issue](https://github.com/rChilLab/adguardhome-cli/issues) with the model and the version, so that this list can be updated.

## Installation

Connect to the gateway with `ssh root@<gateway IP>` and run:

```sh
sh -c "$(curl -fsSL https://raw.githubusercontent.com/rChilLab/adguardhome-cli/main/install.sh)"
```

The [script](install.sh) checks the device, downloads the latest release, verifies its checksum, asks for the address of AGH and runs `adguard install`. DNS and DHCP are interrupted for a few seconds because dnsmasq restarts. Run it again to repair or update an installation, the settings are kept.

Without questions, for example in scripts: put `AGH_URL=http://<AGH IP>:<PORT>` in front of the command.

### Manual installation

If you do not want to run a script from the internet as root:

```sh
mkdir -p /data/adguard && cd /data/adguard
curl -fLO https://github.com/rChilLab/adguardhome-cli/releases/latest/download/adguardhome-cli-linux-arm64
curl -fLO https://github.com/rChilLab/adguardhome-cli/releases/latest/download/SHA256SUMS
sha256sum -c SHA256SUMS && mv adguardhome-cli-linux-arm64 adguard && chmod 755 adguard
/data/adguard/adguard install -agh-url=http://<AGH IP>:<PORT>
```

## Commands

| Command | Effect |
|---|---|
| `install [-agh-url=http://IP:PORT] [-agh-connect-ip=IP] [-agh-backup-url=URL]` | Save settings, set up the service, activate it in dnsmasq |
| `uninstall` | Remove the service and the dnsmasq entry. The binary and config stay |
| `start`, `stop`, `restart` | Control the service. After `stop`, DNS works as it did without adguard |
| `activate`, `deactivate` | Only add or remove the dnsmasq entry. Lasts until the service starts again, use `auto_activate` to make it permanent |
| `status`, `log [-f]` | State with the URL of the current upstream, and log |
| `config [list]`, `config set key=value`, `config edit` | Show or change the config, then `restart` |
| `upgrade [-y] [<file>]` | Check the GitHub releases of `upgrade_repo` for a newer version and install it after asking. `-y` skips the question, for example in scripts. With a file, install that file |
| `discovered` | Devices with IP, MAC, number of queries and name from DHCP or UniFi, since the service started |
| `cache-stats`, `cache-keys` | Show the cache |
| `trace`, `arp`, `ndp`, `version`, `run` | Same as in the NextDNS CLI |
| `check [-client-ip 10.0.2.50]` | Query AGH, the backup address and the fallback once |
| `diagnose` | Find out in separate network namespaces with which options the dnsmasq of the device is stable. Does not affect the running system |
| `trial br3` | Test with this network only, until Ctrl+C. The UniFi dnsmasq is not touched |

Config: `/data/adguard/adguard.conf`, see `adguard.conf.example`.

## HTTPS

HTTP with an IP is enough for most home networks. To encrypt the connection to AGH, use a host name and also set the IP to connect to, because `adguard` cannot resolve the name itself:

```sh
adguard install -agh-url=https://dns.example.com -agh-connect-ip=<IP>
```

- `agh_connect_ip` is the IP that the name points to: with a reverse proxy the IP of the proxy, otherwise the IP of AGH. In version 0.5.0 it was called `agh_ip`, the old name still works.
- `adguard` connects to this IP and verifies the certificate against the name in `agh_url`. Without a port in the URL, 443 is used.
- The certificate has to be issued by a CA that the gateway trusts, for example Let's Encrypt. If it is invalid or expired, all queries go to Quad9 unfiltered, unless a [backup address](#backup-address) is set.
- AGH can serve HTTPS itself (encryption settings) or run behind a reverse proxy. `http.doh.insecure_enabled` is only needed if the reverse proxy talks HTTP to AGH.
- A reverse proxy has to pass on the `X-Real-IP` header it receives instead of overwriting it, and its IP has to be in `dns.trusted_proxies`. Otherwise AGH does not see the individual clients.

Back to HTTP: `adguard config set agh_url=http://<AGH IP>:<PORT> agh_connect_ip=`, then `adguard restart`.

## Backup address

If AGH runs behind a reverse proxy, an optional second address keeps the filters working when the proxy is down or its certificate has expired:

```sh
adguard config set agh-backup-url=http://<AGH IP>:<PORT>
adguard restart
```

- The order is `agh_url`, `agh_backup_url`, Quad9. `adguard` returns to `agh_url` by itself.
- The address has to contain an IP. It needs the [AGH settings](#requirements-in-adguard-home) for direct access, including the IP of the gateway in `dns.trusted_proxies`.
- With `http://`, queries in the LAN are not encrypted while the backup is in use. Without a backup address, they go to Quad9 instead, encrypted but unfiltered.

## Device names

AGH asks the gateway for the names of its clients. dnsmasq answers with the names from DHCP. For all other devices, `adguard` answers with the name given in UniFi or, without one, with the name that the device has sent.

- In AGH, enter the IP of the gateway under "Private reverse DNS servers" and turn on the reverse resolving of client addresses. AGH remembers results for a while, so new names can take some time to appear.
- The names are read from the local UniFi database every 5 minutes, read-only and without a password. Other data is not read, and the names only leave the gateway as answers to reverse lookups from your network.
- Spaces and special characters are replaced: "Living Room TV" becomes `Living-Room-TV`.
- Default names that UniFi only shows in its interface are not in the database. Give such devices a name in UniFi.
- To turn this off: `adguard config set unifi-names=false`, then `adguard restart`.

## Behavior

With a backup address, "AGH" in this table means both addresses: Quad9 is only used if neither works.

| Situation | Reaction |
|---|---|
| Connection error or timeout with AGH | This query goes to Quad9 at once, a health check starts immediately |
| 2 failed checks in a row | All queries go to Quad9 |
| 2 successful checks in a row | Back to AGH |
| AGH answers SERVFAIL, Quad9 works | Counts as an outage |
| AGH and Quad9 answer SERVFAIL (no internet) | Stays with AGH, internal rewrites keep working |
| AGH drops the query (blocked client) | REFUSED, no fallback |
| AGH returns an HTTP error | SERVFAIL until the health check switches over |
| Reverse lookup of a private IP | [Device name](#device-names) or NXDOMAIN, never forwarded |

- A newly built message without EDNS options is forwarded. The IP and MAC only go to AGH, by header and path, and never to Quad9.
- There is no list of networks or VLANs. New VLANs work automatically.
- There is no health check while AGH answers real queries. This keeps the query log small.

## Cache

The cache is off by default (`cache_size: 0`). AGH has its own cache, and with a cache in the client, repeated queries would be missing from the AGH query log. The cache is separated by device and only contains answers from AGH.

## Integration into dnsmasq (UniFi OS)

- Entry: `/run/dnsmasq.dhcp.conf.d/adguard.conf`. dnsmasq is then terminated and UniFi restarts it.
- `dnsmasq --test` validates the config first. If dnsmasq does not restart or stops answering, the entry is removed again.
- `install` checks AGH and Quad9 first. It aborts if AGH does not answer and only warns if Quad9 does not.
- It then tests dnsmasq with the entry in isolation and aborts if it crashes.
- The entry is checked every 5 seconds and added again if it is missing.
- If dnsmasq restarts 3 times in 2 minutes with an unchanged UniFi config, the entry is removed. The next attempt follows after 5 minutes, then at increasing intervals.
- If the service fails to start 5 times in 60 seconds, `adguard-rescue.service` removes the entry.
- After a reboot, `/run` is empty. The service waits for dnsmasq and then adds the entry.
- No `cache-size` in the entry: UniFi already sets it, and dnsmasq does not start if it appears twice. dnsmasq does not cache answers with `add-subnet` anyway.
- `wan_instances: true` also integrates into the per-WAN instances (policy-based routes). Without it, `status` and the log warn if queries bypass AGH there.

## Known limitations

- A firmware update removes the link `/usr/local/bin/adguard`. The service adds it again when it starts (since 0.9.1). With older versions, the service keeps running, but the command is only available as `/data/adguard/adguard`. If the service itself is missing after an update, run `/data/adguard/adguard install` again.
- The dnsmasq of UniFi OS 6.0.19 crashes on queries without the Ubiquiti option `bind-to-device`. `main.conf` sets it, and so does `trial`.
- If AGH takes longer than `agh_timeout`, Quad9 answers this one query unfiltered.
- `upgrade` only supports public repositories.
- dnsmasq before 2.92 only adds the MAC to TCP queries once it knows the client from UDP. The ARP table is used instead, which only contains IPv4. The ClientID can be missing over IPv6 in this case, the IP is still reported.

## Build and test

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$(cat VERSION)" -o adguardhome-cli-linux-arm64 .
go test -race ./...
AGH_BIN=/path/AdGuardHome test/integration.sh   # root, real dnsmasq and AGH
test/unifi.sh                                   # root, simulated UniFi gateway
PART=3 test/unifi.sh                            # simulated reboot
PART=4 test/unifi.sh                            # install.sh
```

To release a new version, raise the number in `VERSION` and add a section to `CHANGELOG.md`. After the merge to `main`, a [workflow](.github/workflows/release.yml) runs the tests, builds the binary and publishes the release with the files that `upgrade` needs: `adguardhome-cli-linux-arm64` and `SHA256SUMS`. Without a new number, nothing is released.

## License

[MIT](LICENSE). See also [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
