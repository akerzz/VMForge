#!/usr/bin/env python3
"""Guest-side workloads for tools/bench/bench.py. Runs inside the guest (Arch ISO ships python3).

Fed to `python3 - <mode> ...` through qemu-guest-agent guest-exec (stdin = this file).
Prints exactly one JSON object on stdout. Stdlib only.

Modes:
  disk <dev> <op> <bs> <jobs> <seconds> <region_bytes>
       op: seqread | seqwrite | randread | randwrite | prefill
       O_DIRECT, synchronous, one outstanding I/O per job (jobs = effective queue depth).
  net  <host> <port> <op> <seconds>        op: down | up | rr
"""
import json
import mmap
import os
import random
import socket
import sys
import time


def pct(sorted_vals, p):
    if not sorted_vals:
        return None
    k = min(len(sorted_vals) - 1, int(round(p / 100.0 * (len(sorted_vals) - 1))))
    return sorted_vals[k]


# ---------------------------------------------------------------- disk
def disk_job(dev, op, bs, seconds, start, size, seed, wfd):
    write = op in ("seqwrite", "randwrite", "prefill")
    fd = os.open(dev, (os.O_RDWR if write else os.O_RDONLY) | os.O_DIRECT)
    buf = mmap.mmap(-1, bs)  # page aligned, as O_DIRECT requires
    buf.write(os.urandom(bs))  # incompressible, non-zero (detect-zeroes must not kick in)
    rnd = random.Random(seed)
    blocks = size // bs
    io = os.pwritev if write else os.preadv
    lat = []
    n = 0
    off = start
    t0 = time.perf_counter()
    deadline = t0 + seconds
    seq = op in ("seqread", "seqwrite", "prefill")
    while True:
        if seq:
            if off + bs > start + size:
                if op == "prefill":
                    break
                off = start
            o = off
            off += bs
        else:
            o = start + rnd.randrange(blocks) * bs
        a = time.perf_counter()
        r = io(fd, [buf], o)
        b = time.perf_counter()
        if r != bs:
            raise SystemExit("short io %r at %d" % (r, o))
        n += 1
        if not seq:
            lat.append(b - a)
        if op != "prefill" and b >= deadline:
            break
    elapsed = time.perf_counter() - t0
    if write:
        os.fsync(fd)
    os.close(fd)
    os.write(wfd, (json.dumps({"n": n, "elapsed": elapsed, "lat": lat}) + "\n").encode())
    os.close(wfd)


def disk(dev, op, bs, jobs, seconds, region):
    bs, jobs, seconds, region = int(bs), int(jobs), float(seconds), int(region)
    stripe = (region // jobs) // bs * bs
    kids = []
    for j in range(jobs):
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            try:
                disk_job(dev, op, bs, seconds, j * stripe, stripe, 1000 + j, w)
            finally:
                os._exit(0)
        os.close(w)
        kids.append((pid, r))
    res = []
    for pid, r in kids:
        data = b""
        while True:
            chunk = os.read(r, 1 << 20)
            if not chunk:
                break
            data += chunk
        os.close(r)
        os.waitpid(pid, 0)
        res.append(json.loads(data))
    n = sum(x["n"] for x in res)
    el = max(x["elapsed"] for x in res)
    lat = sorted(l for x in res for l in x["lat"])
    out = {"op": op, "bs": bs, "jobs": jobs, "ios": n, "elapsed": el,
           "MBps": n * bs / el / 1e6, "iops": n / el}
    if lat:
        out["lat_us_p50"] = pct(lat, 50) * 1e6
        out["lat_us_p99"] = pct(lat, 99) * 1e6
    print(json.dumps(out))


# ---------------------------------------------------------------- net
def net(host, port, op, seconds):
    port, seconds = int(port), float(seconds)
    s = socket.create_connection((host, port), timeout=30)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if op == "down":
        s.sendall(b"DOWN %f\n" % seconds)
        buf = bytearray(1 << 20)
        mv = memoryview(buf)
        n = 0
        t0 = None
        while True:
            k = s.recv_into(mv)
            if not k:
                break
            if t0 is None:
                t0 = time.perf_counter()
            n += k
        el = time.perf_counter() - t0
        print(json.dumps({"op": op, "bytes": n, "elapsed": el, "Mbps": n * 8 / el / 1e6}))
    elif op == "up":
        s.sendall(b"UP\n")
        buf = os.urandom(1 << 20)
        t0 = time.perf_counter()
        deadline = t0 + seconds
        n = 0
        while time.perf_counter() < deadline:
            s.sendall(buf)
            n += len(buf)
        s.shutdown(socket.SHUT_WR)
        reply = b""
        while not reply.endswith(b"\n"):
            k = s.recv(4096)
            if not k:
                break
            reply += k
        got, el = reply.split()
        got, el = int(got), float(el)
        print(json.dumps({"op": op, "bytes": got, "elapsed": el, "Mbps": got * 8 / el / 1e6}))
    elif op == "rr":
        s.sendall(b"RR\n")
        lat = []
        deadline = time.perf_counter() + seconds
        while time.perf_counter() < deadline:
            a = time.perf_counter()
            s.sendall(b"x")
            if s.recv(1) != b"x":
                raise SystemExit("rr: bad echo")
            lat.append(time.perf_counter() - a)
        s.close()
        lat.sort()
        print(json.dumps({"op": op, "n": len(lat), "rtt_us_p50": pct(lat, 50) * 1e6,
                          "rtt_us_p99": pct(lat, 99) * 1e6, "tps": len(lat) / seconds}))
    else:
        raise SystemExit("bad net op " + op)


if __name__ == "__main__":
    mode, args = sys.argv[1], sys.argv[2:]
    {"disk": disk, "net": net}[mode](*args)
