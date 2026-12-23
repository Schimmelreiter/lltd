#!/bin/sh
# Interface tests with real sockets in a network namespace (needs root,
# iproute2, python3): what lltd does when its interface goes down, is
# removed, does not exist yet, when a second lltd is started on it, and
# after a lltd was killed.
#
#   peer.py (v1) ---- veth ---- (v0) lltd        tests 1-5
#   peer.py (v1) ---- veth ---- (v0) br0 lltd    test 6
#
# Usage: tests/e2e/iface.sh
# Logs: tests/out/iface-*.log

set -u
cd "$(dirname "$0")/../.."
LLTD=${LLTD:-$(pwd)/lltd}
OUT=$(pwd)/tests/out
mkdir -p "$OUT"
NS=lti
X=00:0d:3a:d7:f2:01
PIDFILE=$OUT/iface.pid
FAILED=0

in_ns() { ip netns exec $NS "$@"; }

cleanup() {
	ip netns pids $NS 2>/dev/null | xargs -r kill -9 2>/dev/null
	sleep 0.2
	ip netns del $NS 2>/dev/null
}
trap cleanup EXIT INT TERM
cleanup
ip netns add $NS
in_ns ip link set lo up

veth() {
	in_ns ip link add v0 type veth peer name v1
	in_ns ip link set v0 up
	in_ns ip link set v1 up
}

# start lltd in the namespace; its PID comes from the PID file, $! may be a shell
start() {   # <log name> <lltd options...>
	log="$OUT/iface-$1.log"; shift
	rm -f "$PIDFILE"
	in_ns "$LLTD" -f -vv -p "$PIDFILE" "$@" > "$log" 2>&1 &
	JOB=$!
	sleep 0.5
	PID=$(cat "$PIDFILE" 2>/dev/null)
	alive || { PID=""; fail "lltd is not running (see $log)"; }
}

alive() { [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; }
stop() { [ -n "$PID" ] && kill "$PID" 2>/dev/null; wait "$JOB" 2>/dev/null; PID=""; }

ok() { echo "ok   - $1"; }
fail() { echo "FAIL - $1"; FAILED=1; }
check() { if [ "$1" = 0 ]; then ok "$2"; else fail "$2"; fi; }

ticks() { [ -n "$PID" ] && awk '{ print $14 + $15 }' "/proc/$PID/stat" 2>/dev/null; }

# lltd must not use the CPU while it has nothing to do: less than 10 % of one
# core over two seconds (a poll() loop on a socket error would use all of it)
idle() {    # <description>
	t0=$(ticks); sleep 2; t1=$(ticks)
	hz=$(getconf CLK_TCK)
	if [ -n "$t0" ] && [ -n "$t1" ] && [ $((t1 - t0)) -lt $((hz / 5)) ]; then
		ok "$1 (CPU $((t1 - t0)) ticks in 2 s)"
	else
		fail "$1 (CPU ${t0:-?} -> ${t1:-?} ticks in 2 s)"
	fi
}

hello() { in_ns python3 tests/e2e/peer.py hello v1 "${1:-3}"; }

# ---------------------------------------------------------------- 1
echo "1: the interface goes down and comes up again"
veth
start down -i v0
hello > /dev/null; check $? "answers while the interface is up"
in_ns ip link set v0 down
idle "idle while the interface is down"
in_ns ip link set v0 up
in_ns ip link set v1 up
idle "idle after the interface is up again"
hello 6 > /dev/null; check $? "answers again"

# ---------------------------------------------------------------- 2
echo "2: the interface is removed and created again under the same name"
in_ns ip link del v0
idle "idle while the interface is gone"
veth
hello 8 > /dev/null; check $? "answers on the new interface"
stop

# ---------------------------------------------------------------- 3
echo "3: lltd is started before the interface exists"
in_ns ip link del v0
start early -i v0
alive; check $? "keeps running without the interface"
idle "idle while waiting"
veth
hello 8 > /dev/null; check $? "answers once the interface exists"
stop

# ---------------------------------------------------------------- 4
echo "4: -i auto before there is a default route"
start auto -i auto
alive; check $? "keeps running without a default route"
in_ns ip addr add 192.168.99.2/24 dev v0
in_ns ip route add default via 192.168.99.1 dev v0
MAC=$(in_ns ip link show v0 | awk '/link\/ether/ { print $2 }')
H=$(hello 8); rc=$?
check $rc "answers on the interface of the default route"
[ "$rc" = 0 ] && { [ "$H" = "hello $MAC host-id $MAC" ]; check $? "Host ID is the address of the interface ($H)"; }

# ---------------------------------------------------------------- 5
echo "5: a second lltd on the same interface"
in_ns timeout 3 "$LLTD" -f -i v0 > "$OUT/iface-second.log" 2>&1
[ $? = 1 ] && grep -q "another lltd" "$OUT/iface-second.log"
check $? "the second lltd ends with an error message"
hello > /dev/null; check $? "the first one still answers"
stop
in_ns ip addr del 192.168.99.2/24 dev v0

# ---------------------------------------------------------------- 6
echo "6: bridge fdb entries of a killed lltd"
in_ns ip link add br0 type bridge
in_ns ip link set v0 master br0
in_ns ip link set br0 up
sleep 0.5
start bridge1 -i br0
in_ns python3 tests/e2e/peer.py train v1 $X > /dev/null; check $? "a Train source is registered"
[ -n "$PID" ] && kill -9 "$PID"; wait "$JOB" 2>/dev/null
if in_ns bridge fdb show br br0 | grep -i "^$X" | grep -qi permanent; then
	ok "the killed lltd left its entry in the bridge"
	start bridge2 -i br0
	! in_ns bridge fdb show br br0 | grep -qi "^$X"
	check $? "the next lltd removes it at start"
	stop
else
	fail "no fdb entry to test with"
fi

[ "$FAILED" = 0 ] && echo "IFACE: PASS" || echo "IFACE: FAIL"
exit "$FAILED"
