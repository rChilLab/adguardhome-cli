#!/bin/sh
# Installs or updates adguard on a UniFi gateway:
#   sh -c "$(curl -fsSL https://raw.githubusercontent.com/rChilLab/adguardhome-cli/main/install.sh)"
# It checks the device, downloads the latest release, verifies its checksum, asks
# for the address of AdGuard Home and runs "adguard install". Without a terminal,
# set AGH_URL and, if it contains a host name, AGH_CONNECT_IP.
set -eu

dir=/data/adguard
bin=$dir/adguard
file=adguardhome-cli-linux-arm64
url=https://github.com/rChilLab/adguardhome-cli/releases/latest/download

fail() {
	echo "Error: $*" >&2
	exit 1
}

# ask reads from the terminal, because stdin can be the script itself.
ask() {
	printf '%s ' "$1" >/dev/tty
	read -r answer </dev/tty || fail "no input"
}

check_device() {
	[ "$(id -u)" = 0 ] || fail "please run as root"
	{ [ -d /data ] && [ -d /run/dnsmasq.dhcp.conf.d ]; } || fail "this is not a supported UniFi gateway"
	[ "$(uname -m)" = aarch64 ] || fail "only arm64 is supported, this device is $(uname -m)"
	[ ! -e /run/dnsfilter/dnsfilter ] || fail "Content Filtering is enabled in UniFi, please disable it first"
	! systemctl is-active --quiet nextdns || fail "the NextDNS CLI is running, please uninstall it first"
}

download() {
	echo "Downloading the latest release ..."
	mkdir -p "$dir"
	tmp=$(mktemp -d "$dir/.install.XXXXXX")
	trap 'rm -rf "$tmp"' EXIT
	trap 'exit 1' HUP INT TERM
	for f in "$file" SHA256SUMS; do
		curl -fsSL --connect-timeout 10 -o "$tmp/$f" "$url/$f" || fail "download of $f failed"
	done
	(cd "$tmp" && grep " [ *]$file\$" SHA256SUMS | sha256sum -c - >/dev/null) || fail "wrong checksum, nothing was installed"
	chmod 755 "$tmp/$file"
	version=$("$tmp/$file" version) || fail "the downloaded file does not run on this device"
	[ ! -e "$bin" ] || cp -p "$bin" "$bin.old"
	mv "$tmp/$file" "$bin"
	echo "Downloaded: $version"
}

# save_address stores the address. The binary validates it.
save_address() {
	addr=$1 ip=$2
	case $addr in
	*://*) ;;
	*) addr=http://$addr ;;
	esac
	"$bin" config set "agh_url=$addr" "agh_connect_ip=$ip" >/dev/null
}

# has_name reports whether an address contains a host name instead of an IP.
has_name() {
	host=${1#*://}
	host=${host%%/*}
	case $host in
	\[*) return 1 ;;
	esac
	case ${host%%:*} in
	*[!0-9.]*) return 0 ;;
	esac
	return 1
}

configure() {
	if [ -n "${AGH_URL:-}" ]; then
		save_address "$AGH_URL" "${AGH_CONNECT_IP:-}" || fail "please check AGH_URL and AGH_CONNECT_IP"
		return
	fi
	current=$("$bin" config list 2>/dev/null | sed -n 's/^agh_url: //p')
	if ! (: </dev/tty) 2>/dev/null; then
		[ -n "$current" ] || fail "no terminal to ask for the address, please set AGH_URL"
		return 0
	fi
	while :; do
		if [ -n "$current" ]; then
			ask "Address of AdGuard Home [$current]:"
			[ -n "$answer" ] || return 0
		else
			ask "Address of AdGuard Home, e.g. http://192.168.1.10:3000:"
			[ -n "$answer" ] || continue
		fi
		addr=$answer ip=
		if has_name "$addr"; then
			ask "IP address that this name points to:"
			ip=$answer
		fi
		if save_address "$addr" "$ip"; then return 0; fi
	done
}

# Called in the last line, so that an incomplete download does nothing.
main() {
	check_device
	download
	configure
	echo "Installing, DNS and DHCP are interrupted for a few seconds ..."
	"$bin" install || fail "not installed, see the message above. Then run this command again"
}

main
