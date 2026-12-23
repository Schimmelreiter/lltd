#!/usr/bin/env python3
"""Small LLTD peer for the interface tests (tests/e2e/iface.sh).

  peer.py hello <interface> [seconds]
      Sends quick discovery Discover frames and waits for a Hello. Prints the
      responder's address and its Host ID attribute; exit status 1 if no
      Hello arrives in time.

  peer.py train <interface> <test address>
      Runs the start of a topology round: association, Charge, and an
      acknowledged Emit with one Train frame from the test address. Exit
      status 1 if the Emit is not acknowledged. No Reset is sent, so the
      responder keeps the test address registered for its hold time.
"""
import socket
import struct
import sys
import time

ETH_P_LLTD = 0x88D9
TOS_TOPO, TOS_QUICK = 0, 1
F_DISCOVER, F_HELLO, F_EMIT, F_ACK, F_CHARGE = 0, 1, 2, 5, 9
BCAST = b"\xff" * 6


def mac_str(b):
    return ":".join("%02x" % x for x in b)


class Peer:
    def __init__(self, ifname):
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_LLTD))
        self.sock.bind((ifname, ETH_P_LLTD))
        self.me = self.sock.getsockname()[4][:6]
        self.xid = int(time.time() * 1000) % 65000 + 1

    def frame(self, tos, fn, dst, seq, payload=b""):
        f = dst + self.me + struct.pack("!HBBBB", ETH_P_LLTD, 1, tos, 0, fn)
        f += dst + self.me + struct.pack("!H", seq) + payload
        return f.ljust(60, b"\0")

    def discover(self, tos, stations=()):
        p = struct.pack("!HH", 0, len(stations)) + b"".join(stations)
        self.sock.send(self.frame(tos, F_DISCOVER, BCAST, self.xid, p))

    def wait(self, fn, seconds, seq=None, src=None):
        end = time.time() + seconds
        while True:
            left = end - time.time()
            if left <= 0:
                return None
            self.sock.settimeout(left)
            try:
                d, addr = self.sock.recvfrom(2000)
            except socket.timeout:
                return None
            if addr[2] == socket.PACKET_OUTGOING or len(d) < 32 or d[17] != fn:
                continue
            if seq is not None and struct.unpack("!H", d[30:32])[0] != seq:
                continue
            if src is not None and d[24:30] != src:
                continue
            return d

    def hello(self, tos, seconds):
        """Discover until a Hello arrives; returns the Hello frame or None."""
        end = time.time() + seconds
        while time.time() < end:
            self.discover(tos)
            h = self.wait(F_HELLO, 0.3)
            if h:
                return h
        return None


def host_id(hello):
    i = 32 + 14
    while i + 2 <= len(hello) and hello[i] != 0:
        t, n = hello[i], hello[i + 1]
        if t == 1:
            return hello[i + 2:i + 2 + n]
        i += 2 + n
    return b""


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("hello", "train"):
        sys.exit(__doc__)
    peer = Peer(sys.argv[2])
    if sys.argv[1] == "hello":
        h = peer.hello(TOS_QUICK, float(sys.argv[3]) if len(sys.argv) > 3 else 3.0)
        if not h:
            print("no Hello")
            sys.exit(1)
        print("hello %s host-id %s" % (mac_str(h[24:30]), mac_str(host_id(h))))
        return
    x = bytes(int(v, 16) for v in sys.argv[3].split(":"))
    h = peer.hello(TOS_TOPO, 6.0)
    if not h:
        print("no Hello")
        sys.exit(1)
    resp = h[24:30]
    peer.discover(TOS_TOPO, [resp])     # acknowledges the Hello: the session is complete
    time.sleep(0.2)
    for _ in range(3):
        peer.sock.send(peer.frame(TOS_TOPO, F_CHARGE, resp, 0))
    desc = bytes([0, 0]) + x + peer.me   # Train, no pause, from X to the peer
    peer.sock.send(peer.frame(TOS_TOPO, F_EMIT, resp, 1, struct.pack("!H", 1) + desc))
    if not peer.wait(F_ACK, 1.5, seq=1, src=resp):
        print("Emit not acknowledged")
        sys.exit(1)
    print("train %s acknowledged by %s" % (mac_str(x), mac_str(resp)))


if __name__ == "__main__":
    main()
