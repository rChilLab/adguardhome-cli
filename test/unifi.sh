#!/bin/bash
# Test of the dnsmasq integration on a simulated UniFi gateway: own mount and
# network namespace, UniFi paths below /run, dnsmasq is restarted after exit as
# on UniFi OS, and systemctl is replaced by a script.
# PART=1 (trial, diagnose), PART=2 (install), PART=3 (boot) and PART=4 (install.sh)
# can run in parallel. Without PART, 1 and 2 run.
# Needs root, iproute2, iptables, dnsmasq, dig, openssl and go.
set -u
cd "$(dirname "$0")/.."
if [ "${INNER:-}" != 1 ]; then
  B=$(mktemp -d); trap 'rm -rf "$B"' EXIT
  go build -o $B/adguard . && go build -o $B/fakedoh ./test/fakedoh || exit 1
  mkdir -p /data /etc/systemd/system
  INNER=1 B=$B unshare -mnpf --mount-proc "$0"; exit $?
fi
for d in /run /data /etc/systemd/system /usr/local/bin; do mount -t tmpfs tmpfs $d; done
FAILED=0
ok() { if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: expected '$2', got '$3'"; FAILED=1; fi; }
q() { ip netns exec $1 dig @$2.1 +short +tries=1 +time=2 ${3:-x$RANDOM.test} ${4:-} 2>&1 | head -1; }
wait_q() { for i in $(seq ${4:-60}); do [ "$(q $1 $2)" = "$3" ] && { echo $3; return; }; sleep .3; done; echo timeout; }

ip link set lo up; mkdir -p /run/netns
for i in 2 3; do
  ip netns add c$i; ip link add name br$i type veth peer name eth0 netns c$i
  ip addr add 10.0.$i.1/24 dev br$i; ip link set br$i up
  ip -n c$i addr add 10.0.$i.50/24 dev eth0; ip -n c$i link set eth0 up; ip -n c$i route add default via 10.0.$i.1
done
for a in 9.9.9.9 149.112.112.112 10.0.0.10; do ip addr add $a/32 dev lo; done
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=dns.quad9.net \
  -addext subjectAltName=DNS:dns.quad9.net,DNS:agh.test -keyout $B/k.pem -out $B/c.pem 2>/dev/null
export SSL_CERT_FILE=$B/c.pem
$B/fakedoh 9 9.9.9.9:443 $B/c.pem $B/k.pem >$B/quad9.log 2>&1 & QUAD9=$!
$B/fakedoh 1 10.0.0.10:3000 >$B/agh.log 2>&1 &
$B/fakedoh 3 10.0.0.10:443 $B/c.pem $B/k.pem >$B/aghtls.log 2>&1 &
# Upstream of the ISP, answers with .8
dnsmasq -k -C /dev/null --listen-address=127.0.0.9 --bind-interfaces --no-resolv --no-hosts --address=/#/192.0.2.8 --user=root --pid-file= &

D=/run/dnsmasq.dns.conf.d; H=/run/dnsmasq.dhcp.conf.d; mkdir -p $D $H /run/resolv.conf.d
echo nameserver 127.0.0.9 | tee /run/resolv.conf.d/main >/run/resolv.conf.d/ppp0
common='keep-in-foreground\nno-hosts\nuser=root\nlog-async=100\ndomain-needed\nbogus-priv\ncache-size=10000\ndns-forward-max=1000\nall-servers\ninterface=br2\ninterface=br3\nbind-dynamic\nlocalise-queries\n'
printf "$common" >$D/main.conf
printf "${common}port=20201\n" | grep -v '^interface=lo' >$D/ppp0.conf
echo '# shared' >$H/shared.conf
supervise() { while :; do dnsmasq --pid-file=/run/dnsmasq-$1.pid --resolv-file=/run/resolv.conf.d/$1 --conf-file=$D/$1.conf ${2:-} 2>>$B/dnsmasq.log; sleep .3; done; }
[ "${PART:-0}" = 3 ] || { supervise main --conf-dir=$H/ & supervise ppp0 & }
iptables -t nat -A PREROUTING -p udp --dport 53 -m addrtype --dst-type LOCAL -m mark --mark 0x21940000/0x3ffe0000 -j REDIRECT --to-ports 20201
sleep 1
cp -r $D $B/D0; cp -r $H $B/H0; iptables-save | grep '^-A' >$B/ipt0

mkdir $B/bin /data/adguard; export PATH=$B/bin:$PATH
cat >$B/bin/systemctl <<'S'
#!/bin/bash
echo "$*" >>$B/systemctl.log
U=/etc/systemd/system/adguard.service; P=/run/svc.pid
alive() { [ -f $P ] && kill -0 $(cat $P) 2>/dev/null; }
stop() { alive && { kill $(cat $P); while alive; do sleep .1; done; }; rm -f $P; }
start() { alive || { setsid $(sed -n 's/^ExecStart=//p' $U) >>$B/svc.log 2>&1 & echo $! >$P; }; }
case $1 in
  is-active) [ "${@: -1}" = adguard ] && alive;;
  start) start;; stop) stop;; restart) stop; start;; disable) stop;; *) true;;
esac
S
chmod +x $B/bin/systemctl
A=/data/adguard/adguard; cp $B/adguard $A; $A config set agh_url=http://10.0.0.10:3000 cache-size=1MB >/dev/null
cat >$B/bin/dnsmasq <<'S'
#!/bin/bash
# Like the dnsmasq of the gateway: knows bind-to-device and crashes without it.
# $B/crash forces crashes for more options.
args=(); dev=0
for a in "$@"; do if [ "$a" = --bind-to-device ]; then dev=1; args+=(--bind-interfaces); else args+=("$a"); fi; done
case "$*" in
  *--test*|*pid-file=/run/*) ;;
  *$(cat $B/crash 2>/dev/null || echo NEVER)*) sleep .5; kill -SEGV $$;;
  *main.conf*) ;;
  *) [ $dev = 1 ] || { sleep .5; kill -SEGV $$; };;
esac
exec /usr/sbin/dnsmasq "${args[@]}"
S
chmod +x $B/bin/dnsmasq
# UniFi database with names for the clients
cat >$B/bin/psql <<S
#!/bin/sh
echo '{"mac":"$(ip netns exec c3 cat /sys/class/net/eth0/address)","name":"Living Room TV","hostname":"tv"}'
S
chmod +x $B/bin/psql; mkdir -p /run/postgresql; touch /run/postgresql/.s.PGSQL.5434
mainpid() { cat /run/dnsmasq-main.pid; }

if [ "${PART:-0}" != 3 ]; then ok "baseline" 192.0.2.8 "$(q c2 10.0.2)"; P0=$(mainpid); fi
if [ "${PART:-1}" = 1 ]; then
echo "== trial with one network"
$A trial br3 >$B/trial.log 2>&1 & T=$!
ok "br3 through AGH" 192.0.2.1 "$(wait_q c3 10.0.3 192.0.2.1)"
ok "br3 over TCP" 192.0.2.1 "$(q c3 10.0.3 t.test +tcp)"
ok "br2 unchanged" 192.0.2.8 "$(q c2 10.0.2)"
ok "AGH sees br3 client" 1 "$(grep -c '^t.test.*realip="10.0.3.50"' $B/agh.log)"
kill -HUP $T; wait $T
ok "br3 as before afterwards" 192.0.2.8 "$(q c3 10.0.3)"
ok "iptables as before" "" "$(iptables-save | grep '^-A' | diff $B/ipt0 - 2>&1)"
ok "UniFi dnsmasq not touched" $P0 "$(mainpid)"
ok "no test instance left" 0 "$(pgrep -fc 'port=5355')"

printf -- --port=5355 >$B/crash; $A trial br3 >$B/trial2.log 2>&1; ok "trial aborts before redirecting" "1 0" "$? $(iptables-save | grep -c 5355)"; rm $B/crash

echo "== broken config is not loaded"
echo cache-size=5 >$H/bad.conf
timeout -s TERM 3 $A run -dnsmasq >$B/bad.log 2>&1
ok "rejected" 1 "$(grep -c 'illegal repeated keyword' $B/bad.log)"
ok "dnsmasq keeps running" $P0 "$(mainpid)"
rm $H/bad.conf

echo "== diagnose"
$A diagnose | tee $B/diag.log
ok "diagnose finds crash" 1 "$(grep -c 'EXITED.*segmentation fault' $B/diag.log)"
ok "install variant ok" 1 "$(grep -c 'as used by install *ok' $B/diag.log)"
printf entry.conf >$B/crash; $A install -agh-url=http://10.0.0.10:3000 >/dev/null 2>$B/inst.log; ok "install refused" 1 $?
ok "reason given" 1 "$(grep -c 'not stable' $B/inst.log)"
rm $B/crash
ok "main not touched" "$P0 192.0.2.8" "$(mainpid) $(q c2 10.0.2)"
ok "no namespaces left" 0 "$(ip netns | grep -c diag)"

fi
if [ "${PART:-2}" = 2 ]; then
echo "== install"
$A install -agh-url=http://10.0.0.10:3000; ok "install" 0 $?
ok "network 2" 192.0.2.1 "$(wait_q c2 10.0.2 192.0.2.1)"; ok "network 3" 192.0.2.1 "$(q c3 10.0.3 n3.test)"
ok "AGH sees network 3" 1 "$(grep -c '^n3.test.*realip="10.0.3.50"' $B/agh.log)"
ok "not sent to Quad9" 0 "$(grep -c '^n3.test' $B/quad9.log)"
P1=$(mainpid); sleep 6; ok "no further restart" $P1 "$(mainpid)"
ok "UniFi name in reverse lookup" Living-Room-TV. "$(q c2 10.0.2 50.3.0.10.in-addr.arpa PTR)"
ok "UniFi name in discovered" 1 "$(adguard discovered | grep -c '^10.0.3.50 .*Living Room TV$')"
ok "unknown address" 1 "$(ip netns exec c2 dig @10.0.2.1 +tries=1 -x 10.0.3.99 | grep -c NXDOMAIN)"
ok "reverse lookups not forwarded" 0 "$(cat $B/agh.log $B/quad9.log | grep -c in-addr.arpa)"
echo "$(date +%s) 02:00:00:00:00:99 10.0.3.50 testdevice *" >/run/dnsmasq.lease
adguard status
ok "discovered" testdevice "$(adguard discovered | awk '$1=="10.0.3.50"{print $NF}')"
ok "cache-keys" 1 "$(adguard cache-keys | grep -c n3.test)"
ok "cache-stats" 1 "$(adguard cache-stats | grep -c ^entries)"
ok "trace" 1 "$(adguard trace | grep -c 'integration).run')"
ok "arp" 1 "$(adguard arp | grep -c 10.0.3.50)"; adguard ndp >/dev/null; ok "ndp" 0 $?
adguard deactivate; ok "deactivate" 192.0.2.8 "$(wait_q c2 10.0.2 192.0.2.8 10)"
sleep 6; ok "stays off" 192.0.2.8 "$(q c2 10.0.2)"
adguard activate; ok "activate" "0 192.0.2.1" "$? $(q c2 10.0.2)"
P2=$(cat /run/svc.pid); adguard upgrade $B/adguard; ok "upgrade from file" 0 $?
ok "restarted after upgrade" 1 $(( P2 != $(cat /run/svc.pid) )); wait_q c2 10.0.2 192.0.2.1 >/dev/null; sleep 1
kill $(mainpid); sleep 1; ok "UniFi restarts dnsmasq" 192.0.2.1 "$(wait_q c2 10.0.2 192.0.2.1 10)"
adguard restart; wait_q c2 10.0.2 192.0.2.1 >/dev/null; sleep 1
rm $H/adguard.conf; kill $(mainpid); ok "UniFi deletes entry" 192.0.2.8 "$(wait_q c2 10.0.2 192.0.2.8 10)"
ok "entry comes back" 192.0.2.1 "$(wait_q c2 10.0.2 192.0.2.1 150)"

echo "== stop and start"
$A stop; ok "stop" 192.0.2.8 "$(q c2 10.0.2)"
ok "status without WAN lines" 0 "$($A status | grep -c WAN)"
echo 'wan_instances: true' >>/data/adguard/adguard.conf
$A start; ok "start" 192.0.2.1 "$(wait_q c2 10.0.2 192.0.2.1)"
sleep 1; ok "WAN instance active" 192.0.2.1 "$(ip netns exec c2 dig @10.0.2.1 -p 20201 +short +time=2 w.test)"
ok "status shows the WAN instance" 1 "$($A status | grep -c '^WAN instance .* active$')"
for i in 1 2 3; do kill -SEGV $(mainpid); sleep 5.5; done
ok "crash loop: entry removed" "192.0.2.8 1" "$(wait_q c2 10.0.2 192.0.2.8 10) $(grep -c 'keeps restarting' $B/svc.log)"
adguard activate; ok "activate afterwards" "0 192.0.2.1" "$? $(wait_q c2 10.0.2 192.0.2.1 10)"
kill -9 $(cat /run/svc.pid); sleep .3
sed -n 's/^ExecStart=//p' /etc/systemd/system/adguard-rescue.service | sed 's/\$\$/$/g' >$B/rescue.sh; sh $B/rescue.sh
ok "rescue after crash" 192.0.2.8 "$(wait_q c2 10.0.2 192.0.2.8 10)"
ok "rescue restores files" "" "$(diff -r $B/D0 $D; diff -r $B/H0 $H)"
$A start; ok "start again" 192.0.2.1 "$(wait_q c2 10.0.2 192.0.2.1)"; sleep 2

echo "== HTTPS with a host name"
$A install -agh-url=https://agh.test -agh-connect-ip=10.0.0.10; ok "install with host name" 0 $?
ok "AGH over HTTPS" 192.0.2.3 "$(wait_q c2 10.0.2 192.0.2.3)"; q c3 10.0.3 tls.test >/dev/null
ok "AGH sees client over HTTPS" 1 "$(grep -c '^tls.test.*realip="10.0.3.50"' $B/aghtls.log)"
ok "status shows the address" 1 "$($A status | grep -c '^Upstream: .*(https://agh.test/dns-query)$')"
$A config set agh_url=https://wrong.test >/dev/null; $A restart
ok "wrong certificate: Quad9" 192.0.2.9 "$(wait_q c2 10.0.2 192.0.2.9)"
$A config set agh-backup-url=http://10.0.0.10:3000 >/dev/null; $A restart
ok "wrong certificate: backup" 192.0.2.1 "$(wait_q c2 10.0.2 192.0.2.1)"; q c3 10.0.3 backup.test >/dev/null; sleep 2
ok "AGH sees client over backup" 1 "$(grep -c '^backup.test.*realip="10.0.3.50"' $B/agh.log)"
ok "not sent to Quad9 with backup" 0 "$(grep -c '^backup.test' $B/quad9.log)"
$A status; ok "status shows the backup" 1 "$($A status | grep -c '^Upstream: .*backup (http://10.0.0.10:3000/dns-query)')"
$A config set agh_url=http://10.0.0.10:3000 agh_connect_ip= agh_backup_url= >/dev/null; $A restart
ok "back to HTTP with IP" 192.0.2.1 "$(wait_q c2 10.0.2 192.0.2.1)"; sleep 2

echo "== uninstall"
$A uninstall; ok "uninstall" 0 $?
ok "DNS as before" 192.0.2.8 "$(q c2 10.0.2)"
ok "files as before" "" "$(diff -r $B/D0 $D; diff -r $B/H0 $H; ls -A /etc/systemd/system /usr/local/bin | grep adguard; ls -d /run/adguard 2>/dev/null)"
fi
if [ "${PART:-0}" = 4 ]; then
echo "== install.sh, Quad9 is down"
kill $QUAD9; rm -rf /data/adguard; mkdir $B/rel
printf '#!/bin/sh\necho aarch64\n' >$B/bin/uname
# Serves the release from $B/rel: curl ... -o <file> <url>
cat >$B/bin/curl <<S
#!/bin/sh
while [ "\$1" != -o ]; do shift; done
cp "$B/rel/\${3##*/}" "\$2"
S
chmod +x $B/bin/uname $B/bin/curl
cp $B/adguard $B/rel/adguardhome-cli-linux-arm64
(cd $B/rel && sha256sum adguardhome-cli-linux-arm64 >SHA256SUMS)
run_script() { setsid "$@" sh -c "$(cat install.sh)" >$B/script.log 2>&1 </dev/null; }
typed() { printf "$1" | command script -qec 'sh -c "$(cat install.sh)"' /dev/null >$B/script.log 2>&1; }
echo tampered >>$B/rel/adguardhome-cli-linux-arm64
run_script env AGH_URL=http://10.0.0.10:3000; ok "wrong checksum refused" "1 1 " "$? $(grep -c 'wrong checksum' $B/script.log) $(ls -A /data/adguard)"
cp $B/adguard $B/rel/adguardhome-cli-linux-arm64
mkdir /run/dnsfilter; touch /run/dnsfilter/dnsfilter
run_script env AGH_URL=http://10.0.0.10:3000; ok "Content Filtering refused" "1 1" "$? $(grep -c 'Content Filtering' $B/script.log)"; rm -r /run/dnsfilter
run_script env; ok "no terminal, no address" "1 1" "$? $(grep -c 'set AGH_URL' $B/script.log)"
run_script env AGH_URL=http://10.0.0.11:3000; ok "wrong address refused" "1 192.0.2.8" "$? $(q c2 10.0.2)"
rm /data/adguard/adguard.conf
typed 'ftp://x\n1\n10.0.0.10:3000\n'; ok "install with typed address" 0 $?
cat $B/script.log
ok "only a warning about Quad9" 1 "$(grep -c 'Warning: Quad9' $B/script.log)"
ok "DNS through AGH" 192.0.2.1 "$(wait_q c2 10.0.2 192.0.2.1)"
$A config set cache-size=1MB >/dev/null
typed '\n'; ok "run again with Enter" "0 1 1" "$? $(grep -c '^agh_url: http://10.0.0.10:3000$' /data/adguard/adguard.conf) $(grep -c '^cache_size: 1MB' /data/adguard/adguard.conf)"
run_script env; ok "run again without a terminal" 0 $?
typed 'https://agh.test\n10.0.0.10\n'; ok "host name asks for the IP" "0 192.0.2.3" "$? $(wait_q c2 10.0.2 192.0.2.3)"
ok "no temporary files left" "adguard adguard.conf adguard.old" "$(echo $(ls -A /data/adguard))"
$A uninstall >/dev/null; ok "uninstall again" "0 192.0.2.8" "$? $(wait_q c2 10.0.2 192.0.2.8 10)"
fi
if [ "${PART:-0}" = 3 ]; then
echo "== boot"
# The service is enabled and starts before UniFi has created the dnsmasq config.
mv $D $B/D1; mv $H $B/H1
cat >/etc/systemd/system/adguard.service <<S
ExecStart=$A run -dnsmasq -config /data/adguard/adguard.conf
S
systemctl start adguard; sleep 7
ok "waits without dnsmasq" "1 0" "$(systemctl is-active adguard && echo 1) $(grep -c level=ERROR $B/svc.log)"
mv $B/D1 $D; mv $B/H1 $H; supervise main --conf-dir=$H/ &
ok "activated after boot" 192.0.2.1 "$(wait_q c2 10.0.2 192.0.2.1)"
# A firmware update deletes the link, the units and /data stay.
ok "adguard command restored" $A "$(readlink /usr/local/bin/adguard)"
sleep 1
# UniFi changes its config and restarts dnsmasq several times while booting.
for i in 1 2 3 4; do echo "# $i" >>$H/shared.conf; kill $(mainpid); sleep 5.5; done
ok "stays active" 192.0.2.1 "$(wait_q c2 10.0.2 192.0.2.1 10)"
ok "not mistaken for a crash loop" 0 "$(grep -c 'keeps restarting' $B/svc.log)"
systemctl stop adguard
fi
[ $FAILED = 0 ] || { for f in svc trial bad dnsmasq; do echo "-- $f"; tail -n 30 $B/$f.log 2>/dev/null; done; }
exit $FAILED
