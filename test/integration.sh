#!/bin/bash
# Test with a real dnsmasq and a real AdGuard Home in network namespaces.
# Needs root, iproute2, dnsmasq, dig, openssl, curl, python3 and go.
# Usage: AGH_BIN=/path/AdGuardHome test/integration.sh
set -u
cd "$(dirname "$0")/.."
: "${AGH_BIN:?set the path of the AdGuardHome binary}"
W=$(mktemp -d); P=aghc$$; PIDS=(); FAILED=0
cleanup() {
  kill "${PIDS[@]}" 2>/dev/null; wait 2>/dev/null
  for n in udm nas inet c2 c3 c4; do ip netns del $P-$n 2>/dev/null; done
  if [ $FAILED = 0 ]; then rm -rf "$W"; else echo "Logs: $W"; fi
}
trap cleanup EXIT
in_ns() { local n=$1; shift; ip netns exec $P-$n "$@"; }
bg() { local n=$1 log=$2; shift 2; ip netns exec $P-$n "$@" >>"$W/$log" 2>&1 & PIDS+=($!); LAST=$!; }
ok() { if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: expected '$2', got '$3'"; FAILED=1; fi; }
link() { # namespace, interface on the gateway, network, host octet
  ip netns add $P-$1; in_ns $1 ip link set lo up
  ip link add v$$a type veth peer name v$$b
  ip link set v$$a netns $P-udm name $2; ip link set v$$b netns $P-$1 name eth0
  in_ns udm ip addr add $3.1/24 dev $2; in_ns udm ip link set $2 up
  in_ns $1 ip addr add $3.$4/24 dev eth0; in_ns $1 ip link set eth0 up
  in_ns $1 ip route add default via $3.1
}
q() { local n=$1 net=$2; shift 2; in_ns $n dig @$net.1 +short +tries=1 +time=6 "$@" 2>&1 | head -1; }
until_ip() { # waits up to 15 s for an answer
  for i in $(seq 75); do [ "$(q c2 10.0.2 "w$i-$RANDOM.test")" = "$1" ] && { echo "$1"; return; }; sleep .2; done; echo timeout; }

go build -o $W/adguard . && go build -o $W/fakedoh ./test/fakedoh || exit 1
ip netns add $P-udm; in_ns udm ip link set lo up; in_ns udm sysctl -qw net.ipv4.ip_forward=1
link nas br0 10.0.0 10; link inet eth8 198.51.100 2; link c2 br2 10.0.2 50; link c3 br3 10.0.3 50
in_ns inet ip addr add 9.9.9.9/32 dev lo; in_ns inet ip addr add 149.112.112.112/32 dev lo
in_ns udm ip route add 9.9.9.9 via 198.51.100.2; in_ns udm ip route add 149.112.112.112 via 198.51.100.2

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=dns.quad9.net \
  -addext subjectAltName=DNS:dns.quad9.net -keyout $W/k.pem -out $W/c.pem 2>/dev/null
bg inet quad9.log $W/fakedoh 9 :443 $W/c.pem $W/k.pem
bg nas up.log dnsmasq -k -C /dev/null --port=5399 --no-resolv --no-hosts --address=/#/192.0.2.1 --user=root --pid-file=

mkdir $W/agh; cat > $W/agh/AdGuardHome.yaml <<Y
http: {address: 0.0.0.0:3000, doh: {insecure_enabled: true, routes: ['GET /dns-query','POST /dns-query','GET /dns-query/{ClientID}','POST /dns-query/{ClientID}']}}
users: []
dns:
  bind_hosts: [0.0.0.0]
  port: 53
  upstream_dns: [127.0.0.1:5399]
  bootstrap_dns: [127.0.0.1:5399]
  trusted_proxies: [127.0.0.0/8, 10.0.0.1/32]
  use_private_ptr_resolvers: false
querylog: {enabled: true, file_enabled: false, interval: 24h, size_memory: 1000}
filters: []
user_rules: ['||ads.test^']
filtering: {filtering_enabled: true, protection_enabled: true, blocking_mode: default}
schema_version: 35
Y
start_agh() { bg nas agh.log "$AGH_BIN" -w $W/agh -c $W/agh/AdGuardHome.yaml --no-check-update; AGH_PID=$LAST; }
start_agh
echo "agh_url: http://10.0.0.10:3000
client_id_from_mac: ${CLIENT_ID:-false}" > $W/conf
bg udm client.log env SSL_CERT_FILE=$W/c.pem $W/adguard run -config $W/conf
CLIENT=$LAST
# Like the "main" dnsmasq on the gateway, plus our entry.
bg udm dnsmasq.log dnsmasq -k -C /dev/null --no-hosts --all-servers --bogus-priv --user=root --pid-file= \
  --no-resolv --cache-size=10000 --server=127.0.0.1#5354 --add-mac --add-subnet=32,128

ok "AGH answers" 192.0.2.1 "$(until_ip 192.0.2.1)"
ok "AGH filters" 0.0.0.0 "$(q c2 10.0.2 ads.test)"
ok "UDP network 2" 192.0.2.1 "$(q c2 10.0.2 udp-two.test)"
ok "TCP network 3" 192.0.2.1 "$(q c3 10.0.3 +tcp tcp-three.test)"
link c4 br4 10.0.4 77
ok "new VLAN without restart" 192.0.2.1 "$(q c4 10.0.4 new-vlan.test)"
seen() { in_ns nas curl -s "http://127.0.0.1:3000/control/querylog?search=$1" |
  python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print(d[0]["client"], d[0].get("client_id","")) if d else print("nothing")'; }
mac() { [ "${CLIENT_ID:-}" = true ] && in_ns $1 cat /sys/class/net/eth0/address | tr : -; }
ok "AGH sees IP of network 2" "10.0.2.50 $(mac c2)" "$(seen udp-two.test)"
ok "AGH sees IP of network 3" "10.0.3.50 $(mac c3)" "$(seen tcp-three.test)"
ok "AGH sees IP of new VLAN" "10.0.4.77 $(mac c4)" "$(seen new-vlan.test)"

kill $AGH_PID; wait $AGH_PID 2>/dev/null
ok "AGH stopped: first query" 192.0.2.9 "$(q c2 10.0.2 first.test)"
sleep 2
start_agh
ok "return to AGH" 192.0.2.1 "$(until_ip 192.0.2.1)"
ok "filters again" 0.0.0.0 "$(q c2 10.0.2 ads.test)"
in_ns nas ip link set eth0 down
ok "NAS gone: first query" 192.0.2.9 "$(q c2 10.0.2 gone.test)"
sleep 6
T=$(date +%s%N); R=$(q c2 10.0.2 gone2.test); T=$((($(date +%s%N)-T)/1000000))
ok "NAS gone: then without delay (${T} ms)" "192.0.2.9 1" "$R $((T<500))"
in_ns nas ip link set eth0 up; in_ns nas ip route add default via 10.0.0.1 2>/dev/null
ok "return after NAS outage" 192.0.2.1 "$(until_ip 192.0.2.1)"

# AGH blocks a client: it must not get out through the fallback.
in_ns nas curl -s -H 'Content-Type: application/json' http://127.0.0.1:3000/control/access/set \
  -d '{"allowed_clients":[],"disallowed_clients":["10.0.3.50"],"blocked_hosts":[]}'
ok "blocked client stays blocked" "REFUSED" "$(in_ns c3 dig @10.0.3.1 +tries=1 +time=6 denied.test | grep -o REFUSED)"
ok "other clients keep working" 192.0.2.1 "$(q c2 10.0.2 allowed.test)"

hexname() { printf '%s' "$1" | od -An -tx1 | tr -d ' \n'; }
ok "blocked query not sent to Quad9" 0 "$(grep -c "$(hexname denied)" $W/quad9.log)"
ok "Quad9 was used" 1 "$(( $(wc -l <$W/quad9.log) > 0 ))"
MACS=$(for n in c2 c3 c4; do in_ns $n cat /sys/class/net/eth0/address | tr -d :; done | paste -sd'|')
ok "no IP/MAC sent to Quad9" 0 "$(grep -cE "0a00(02|03|04)(32|4d)|$MACS|realip=\"[^\"]" $W/quad9.log)"
kill $CLIENT; wait $CLIENT; ok "clean exit" 0 $?
grep -v level=DEBUG $W/client.log
exit $FAILED
