#!/usr/bin/env python3
# LAB-ONLY: run against the three-container pivot lab in
# v5-lab/pivoting-labs-lab.yml (networks you own). It implements a minimal
# TCP pivot relay so the reader can watch routing decisions, not shells.
#
# Modes:
#   relay <listen_port> <next_host> <next_port>
#       Run on the pivot host: accepts connections and forwards them one hop
#       onward. Chain two relays and you have a double pivot -- no tools, no
#       uploads, stdlib only, which is the point.
#   probe <direct_host> <direct_port> [chain_host chain_port ...]
#       From the attacker box: measure direct reachability and RTT, then the
#       same probe through the relay chain. The RTT multiplier per added hop
#       is the pivot fingerprint defenders can see in latency telemetry.
#
# Expected output shape (probe mode):
#   [direct] 10.20.0.10:9000 reachable rtt=1.8ms
#   [chain ] via 10.10.0.5 -> 10.20.0.10:9000 reachable rtt=4.9ms (x2.7)
#   [chain ] via 10.10.0.5 -> 10.10.0.6 -> ... rtt=8.1ms (x4.5)

import socket
import sys
import time


def handle_relay(listen_port, next_host, next_port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", listen_port))
    srv.listen(8)
    print("[relay] listening on %d -> %s:%d" % (listen_port, next_host, next_port), flush=True)
    while True:
        client, addr = srv.accept()
        # One thread per connection is fine at lab scale; the operator
        # assumption is a handful of tunnels, not a botnet.
        import threading
        threading.Thread(target=pump, args=(client, next_host, next_port),
                         daemon=True).start()


def pump(client, next_host, next_port):
    try:
        upstream = socket.create_connection((next_host, next_port), timeout=5)
    except OSError as e:
        print("[relay] upstream refused: %s" % e, flush=True)
        client.close()
        return
    # Bidirectional byte pump. Nothing inspects or modifies the stream: a
    # relay that understands the protocol it carries is a liability, and a
    # dumb pipe keeps the pivot indistinguishable from normal traffic.
    import threading

    def c2u():
        try:
            while True:
                data = client.recv(65536)
                if not data:
                    break
                upstream.sendall(data)
        except OSError:
            pass
        try:
            upstream.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    t = threading.Thread(target=c2u, daemon=True)
    t.start()
    try:
        while True:
            data = upstream.recv(65536)
            if not data:
                break
            client.sendall(data)
    except OSError:
        pass
    client.close()
    upstream.close()


def rtt_probe(host, port, attempts=5):
    """Median connect RTT. Connect time is the only latency a pure TCP probe
    can measure without the far end cooperating."""
    times = []
    for _ in range(attempts):
        s = socket.socket()
        s.settimeout(3)
        t0 = time.perf_counter()
        try:
            s.connect((host, port))
            dt = (time.perf_counter() - t0) * 1000
            times.append(dt)
        except OSError:
            s.close()
            return None
        finally:
            s.close()
    times.sort()
    return times[len(times) // 2]


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    if sys.argv[1] == "relay":
        listen_port, next_host, next_port = int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
        handle_relay(listen_port, next_host, next_port)
    elif sys.argv[1] == "probe":
        target = (sys.argv[2], int(sys.argv[3]))
        relays = [(sys.argv[i], int(sys.argv[i + 1])) for i in range(4, len(sys.argv) - 1, 2)]
        # direct first: the baseline that decides whether a pivot is needed
        # at all. Pivoting past a directly reachable host is wasted noise.
        direct = rtt_probe(*target)
        if direct is None:
            print("[direct] %s:%s unreachable" % target)
        else:
            print("[direct] %s:%s reachable rtt=%.1fms" % (target[0], target[1], direct))
        base = direct or 0.0
        # walk the chain, relay by relay, measuring the multiplier per hop
        for r in relays:
            rtt = rtt_probe(r[0], r[1])
            if rtt is None:
                print("[chain ] via %s:%d relay DOWN" % r)
                break
            print("[chain ] via %s:%d reachable rtt=%.1fms" % (r[0], r[1], rtt))
            base = rtt if base == 0.0 else base
    else:
        print(__doc__)
        sys.exit(2)


if __name__ == "__main__":
    main()
