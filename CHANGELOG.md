# Changelog

## 0.9.1

- Fixed: after a firmware update, the `adguard` command was missing. The service now restores it when it starts.
- New: list of compatible UniFi OS versions and gateways. See [Compatibility](https://github.com/rChilLab/adguardhome-cli#compatibility).

## 0.9.0

- New: installation with a single command. See [Installation](https://github.com/rChilLab/adguardhome-cli#installation).
- Changed: `adguard install` only warns if Quad9 does not answer. AdGuard Home still has to answer.

## 0.8.2

- Changed: new help text, grouped by topic.
- Changed: `THIRD_PARTY_NOTICES.md` links to the license of the NextDNS CLI instead of including it.

## 0.8.1

- Changed: `adguard status` only shows the WAN instances with `wan_instances: true`. Without it, a warning appears if DNS queries really bypass AdGuard Home.

## 0.8.0

- New: devices without a DHCP name appear in AdGuard Home and in `adguard discovered` with their name from UniFi. See [Device names](https://github.com/rChilLab/adguardhome-cli#device-names).

## 0.7.0

- New: `adguard upgrade` shows the installed and the latest version and asks before it installs anything. `adguard upgrade -y` does not ask. Without a terminal, `-y` is required.
- Changed: `adguard upgrade` no longer replaces a newer version with an older release.

## 0.6.0

- New: optional `agh_backup_url`, a second address of AdGuard Home that is used before Quad9. See [Backup address](https://github.com/rChilLab/adguardhome-cli#backup-address).
- New: `adguard status` shows the URL of the current upstream.
- Changed: `agh_ip` is now called `agh_connect_ip`. The old name still works.

## 0.5.0

- New: HTTPS with a host name. See [HTTPS](https://github.com/rChilLab/adguardhome-cli#https).

## 0.4.0

- First public release.
