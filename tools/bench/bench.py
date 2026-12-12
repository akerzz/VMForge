#!/usr/bin/env python3
"""VMForge benchmark harness: drives QEMU directly with explicit argv variants and measures
boot time, disk, CPU, network and memory inside an Arch Linux live ISO guest.

Guest control goes through qemu-guest-agent (archiso ships it; a udev rule starts it as soon as the
org.qemu.guest_agent.0 virtio-serial port appears). No display, no keyboard scripting.

Stdlib only. See tools/bench/README.md.
"""
import argparse
import base64
import datetime
import json
import os
import platform
import random
import re
import shlex
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_ISO = os.path.expanduser("~/Downloads/archlinux-x86_64.iso")
DEFAULT_WORK = os.path.join(os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "vmforge-bench")
QEMU = shutil.which("qemu-system-x86_64") or "qemu-system-x86_64"
DISK_SIZE = 8 << 30
REGION = 1 << 30  # bytes of the bench disk exercised by disk tests
TAP_HOST, TAP_GUEST = "10.77.0.1", "10.77.0.2"

LIVE = []  # (Popen, description) for emergency cleanup


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, file=sys.stderr, flush=True)


# ============================================================== host info
def sh(cmd):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=20).stdout.strip()
    except Exception as e:  # noqa: BLE001
        return "?(%s)" % e


def read(path, default="?"):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return default


def host_info(work):
    cpu = re.search(r"model name\s*:\s*(.*)", read("/proc/cpuinfo", "")) if os.path.exists("/proc/cpuinfo") else None
    return {
        "date": datetime.datetime.now().isoformat(timespec="seconds"),
        "kernel": platform.release(),
        "os": sh(". /etc/os-release && echo $PRETTY_NAME"),
        "cpu": cpu.group(1) if cpu else "?",
        "p_cores": read("/sys/devices/cpu_core/cpus"),
        "e_cores": read("/sys/devices/cpu_atom/cpus"),
        "governor": read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
        "epp": read("/sys/devices/system/cpu/cpu0/cpufreq/energy_performance_preference"),
        "power_profile": sh("powerprofilesctl get 2>/dev/null"),
        "on_ac": sh("cat /sys/class/power_supply/A*/online 2>/dev/null | head -1"),
        "mem_total": sh("awk '/MemTotal/{print $2\" kB\"}' /proc/meminfo"),
        "thp_enabled": read("/sys/kernel/mm/transparent_hugepage/enabled"),
        "thp_shmem_enabled": read("/sys/kernel/mm/transparent_hugepage/shmem_enabled"),
        "thp_2M_shmem_enabled": read("/sys/kernel/mm/transparent_hugepage/hugepages-2048kB/shmem_enabled"),
        "pkg_temp_start_C": pkg_temp(),
        "thp_defrag": read("/sys/kernel/mm/transparent_hugepage/defrag"),
        "hugepages_total": sh("awk '/HugePages_Total/{print $2}' /proc/meminfo"),
        "qemu": sh(QEMU + " --version | head -1"),
        "passt": sh("passt --version 2>/dev/null | head -1"),
        "work_dir": work,
        "work_fs": sh("df -T %s | tail -1 | awk '{print $2\" (\"$1\")\"}'" % shlex.quote(work)),
        "loadavg_start": read("/proc/loadavg"),
    }


# ============================================================== QMP / QGA
class JsonSock:
    """Line-oriented JSON over a unix socket (QMP and QGA both fit)."""

    def __init__(self, path, timeout=5.0):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.settimeout(timeout)
        self.s.connect(path)
        self.buf = b""

    def send(self, obj):
        self.s.sendall(json.dumps(obj).encode() + b"\n")

    def recv(self, timeout):
        """Next JSON object or None on timeout."""
        deadline = time.monotonic() + timeout
        while True:
            self.buf = self.buf.replace(b"\xff", b"")  # QGA guest-sync-delimited sentinel
            nl = self.buf.find(b"\n")
            if nl >= 0:
                line, self.buf = self.buf[:nl], self.buf[nl + 1:]
                if line.strip():
                    try:
                        return json.loads(line)
                    except ValueError:
                        continue
                continue
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            self.s.settimeout(left)
            try:
                chunk = self.s.recv(1 << 20)
            except socket.timeout:
                return None
            if not chunk:
                raise ConnectionError("socket closed")
            self.buf += chunk

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


class Qmp(JsonSock):
    def __init__(self, path, timeout=10.0):
        super().__init__(path)
        greet = self.recv(timeout)
        if not greet or "QMP" not in greet:
            raise RuntimeError("no QMP greeting")
        self.cmd("qmp_capabilities")

    def cmd(self, name, args=None, timeout=30.0):
        msg = {"execute": name}
        if args:
            msg["arguments"] = args
        self.send(msg)
        while True:
            r = self.recv(timeout)
            if r is None:
                raise TimeoutError("QMP %s timed out" % name)
            if "event" in r:
                continue
            if "error" in r:
                raise RuntimeError("QMP %s: %s" % (name, r["error"]))
            return r.get("return")


class Qga(JsonSock):
    def sync(self, timeout):
        sid = random.randint(1, 2**31)
        self.send({"execute": "guest-sync-delimited", "arguments": {"id": sid}})
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            r = self.recv(deadline - time.monotonic())
            if r is None:
                return False
            if r.get("return") == sid:
                return True
        return False

    def cmd(self, name, args=None, timeout=60.0):
        msg = {"execute": name}
        if args is not None:
            msg["arguments"] = args
        self.send(msg)
        r = self.recv(timeout)
        if r is None:
            raise TimeoutError("QGA %s timed out" % name)
        if "error" in r:
            raise RuntimeError("QGA %s: %s" % (name, r["error"]))
        return r.get("return")

    def exec(self, argv, stdin=None, timeout=300.0):
        args = {"path": argv[0], "arg": list(argv[1:]), "capture-output": True}
        if stdin is not None:
            args["input-data"] = base64.b64encode(stdin if isinstance(stdin, bytes) else stdin.encode()).decode()
        pid = self.cmd("guest-exec", args)["pid"]
        deadline = time.monotonic() + timeout
        delay = 0.02
        while True:
            st = self.cmd("guest-exec-status", {"pid": pid})
            if st.get("exited"):
                out = base64.b64decode(st.get("out-data", "")).decode(errors="replace")
                err = base64.b64decode(st.get("err-data", "")).decode(errors="replace")
                return st.get("exitcode", -1), out, err
            if time.monotonic() > deadline:
                raise TimeoutError("guest-exec %s timed out" % argv)
            time.sleep(delay)
            delay = min(delay * 2, 0.5)

    def run(self, script, timeout=300.0):
        """sh -c script; raise on failure; return stdout."""
        rc, out, err = self.exec(["/bin/sh", "-c", script], timeout=timeout)
        if rc != 0:
            raise RuntimeError("guest sh failed rc=%s: %s\n%s%s" % (rc, script, out[-2000:], err[-2000:]))
        return out

    def write_file(self, path, data, mode="0755"):
        h = self.cmd("guest-file-open", {"path": path, "mode": "w"})
        step = 48 << 10
        for i in range(0, len(data), step):
            self.cmd("guest-file-write", {"handle": h, "buf-b64": base64.b64encode(data[i:i + step]).decode()})
        self.cmd("guest-file-close", {"handle": h})
        self.run("chmod %s %s" % (mode, path))


# ============================================================== host-side network peer
class NetServer:
    """Tiny TCP peer for guest<->host tests. Protocol (first line from client):
    DOWN <secs> : server streams data for <secs>, then closes.
    UP          : server reads until EOF, replies "<bytes> <secs>\\n" (timed from first byte).
    RR          : 1-byte echo until EOF (request/response latency)."""

    def __init__(self, bind="127.0.0.1", port=0):
        self.ls = socket.socket()
        self.ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.ls.bind((bind, port))
        self.ls.listen(16)
        self.port = self.ls.getsockname()[1]
        self.payload = os.urandom(4 << 20)
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.ls.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(c,), daemon=True).start()

    def handle(self, c):
        try:
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            f = b""
            while b"\n" not in f:
                k = c.recv(64)
                if not k:
                    return
                f += k
            line, rest = f.split(b"\n", 1)
            cmd = line.split()
            if cmd[0] == b"DOWN":
                deadline = time.monotonic() + float(cmd[1])
                mv = memoryview(self.payload)
                while time.monotonic() < deadline:
                    c.sendall(mv)
                c.shutdown(socket.SHUT_WR)
                c.recv(1)
            elif cmd[0] == b"UP":
                buf = bytearray(4 << 20)
                n = len(rest)
                t0 = time.perf_counter() if n else None
                while True:
                    k = c.recv_into(buf)
                    if not k:
                        break
                    if t0 is None:
                        t0 = time.perf_counter()
                    n += k
                c.sendall(b"%d %f\n" % (n, time.perf_counter() - (t0 or time.perf_counter())))
            elif cmd[0] == b"RR":
                pending = rest
                while True:
                    if not pending:
                        pending = c.recv(64)
                        if not pending:
                            break
                    c.sendall(pending[:1])
                    pending = pending[1:]
        except OSError:
            pass
        finally:
            c.close()

    def close(self):
        self.ls.close()


def netserver_main(bind, port):
    NetServer(bind, port)
    while True:
        time.sleep(3600)


# ============================================================== ISO / boot
def iso_boot_files(iso, work):
    """Extract kernel + initrd once (cached) so we can direct-kernel-boot without a bootloader menu."""
    st = os.stat(iso)
    d = os.path.join(work, "iso-%d-%d" % (st.st_size, int(st.st_mtime)))
    kern, initrd, meta = os.path.join(d, "vmlinuz"), os.path.join(d, "initrd.img"), os.path.join(d, "append.txt")
    if not os.path.exists(meta):
        os.makedirs(d, exist_ok=True)
        listing = subprocess.run(["isoinfo", "-R", "-f", "-i", iso], capture_output=True, text=True, check=True).stdout
        uuid = next((os.path.basename(l)[:-5] for l in listing.split() if l.startswith("/boot/") and l.endswith(".uuid")), None)
        if not uuid:
            raise SystemExit("not an archiso image (no /boot/*.uuid): " + iso)
        for src, dst in (("/arch/boot/x86_64/vmlinuz-linux", kern), ("/arch/boot/x86_64/initramfs-linux.img", initrd)):
            with open(dst, "wb") as f:
                subprocess.run(["isoinfo", "-R", "-i", iso, "-x", src], stdout=f, check=True)
        with open(meta, "w") as f:
            f.write("archisobasedir=arch archisosearchuuid=%s console=ttyS0,115200 quiet" % uuid)
    return kern, initrd, read(meta)


# ============================================================== variants -> argv
BASE = dict(aio="io_uring", cache="none", queues=None, iothreads=1, net="user", pin=None, mem="default",
            nocow=False, cpus=4, ram_mb=4096)

# name, knobs, workloads, what it isolates
MATRIX = [
    ("base", {}, ["boot", "mem", "disk", "cpu", "net"], "io_uring, 1 iothread (blk default num-queues=vCPUs), slirp, unpinned, anon RAM"),
    ("aio-threads", {"aio": "threads"}, ["disk"], "disk: aio=threads"),
    ("aio-native", {"aio": "native"}, ["disk"], "disk: aio=native (Linux AIO)"),
    ("blk-1q", {"queues": 1}, ["disk"], "disk: num-queues=1, 1 iothread"),
    ("blk-mq-4iot", {"queues": 4, "iothreads": 4}, ["disk"], "disk: 4 queues mapped over 4 iothreads (iothread-vq-mapping)"),
    ("disk-nocow", {"nocow": True}, ["disk"], "disk: qcow2 in a btrfs +C (NOCOW) directory"),
    # same disk knobs on NOCOW: btrfs CoW fragmentation dominates the CoW numbers, these isolate aio/queues
    ("nocow-aio-threads", {"nocow": True, "aio": "threads"}, ["disk"], "disk on NOCOW: aio=threads"),
    ("nocow-aio-native", {"nocow": True, "aio": "native"}, ["disk"], "disk on NOCOW: aio=native"),
    ("nocow-blk-1q", {"nocow": True, "queues": 1}, ["disk"], "disk on NOCOW: num-queues=1"),
    ("nocow-mq-4iot", {"nocow": True, "queues": 4, "iothreads": 4}, ["disk"], "disk on NOCOW: 4 queues over 4 iothreads"),
    ("net-passt", {"net": "passt"}, ["net"], "net: -netdev passt (QEMU-spawned passt, socket)"),
    ("net-passt-vu", {"net": "passt-vu", "mem": "memfd"}, ["net"], "net: passt vhost-user (needs shared memfd RAM)"),
    ("net-tap", {"net": "tap"}, ["net"], "net: tap in a user+net namespace, vhost=off"),
    ("net-tap-vhost", {"net": "tap-vhost"}, ["net"], "net: tap in a user+net namespace, vhost=on (/dev/vhost-net)"),
    ("pin-P-ht", {"pin": "P-ht"}, ["cpu"], "vCPU0-3 -> host 0-3 (2 P-cores, both HT siblings; matches guest threads=2)"),
    ("pin-P-spread", {"pin": "P-spread"}, ["cpu"], "vCPU0-3 -> host 0,2,4,6 (one thread per P-core)"),
    ("pin-E", {"pin": "E"}, ["cpu"], "vCPU0-3 -> E-cores 8-11"),
    ("mem-memfd", {"mem": "memfd"}, ["mem", "cpu"], "RAM: memory-backend-memfd,share=on"),
    ("base-repeat", {}, ["boot", "mem", "disk", "cpu", "net"], "base again at the end: drift/noise check"),
]

PIN_SETS = {"P-ht": [0, 1, 2, 3], "P-spread": [0, 2, 4, 6], "E": [8, 9, 10, 11]}


def build_argv(k, disk, iso, boot, run):
    """Mirror of src/vm/builder.rs (Linux guest, BIOS, in-app display replaced by -display none)."""
    cpus = k["cpus"]
    threads = 2 if cpus >= 4 and cpus % 2 == 0 else 1
    a = ["-name", "guest=vmforge-bench,debug-threads=on", "-nodefaults", "-no-user-config",
         "-machine", "q35,accel=kvm", "-cpu", "host",
         "-smp", "%d,sockets=1,cores=%d,threads=%d" % (cpus, cpus // threads, threads)]
    if k["mem"] == "memfd":
        a += ["-object", "memory-backend-memfd,id=ram0,size=%dM,share=on" % k["ram_mb"],
              "-machine", "memory-backend=ram0", "-m", "%dM" % k["ram_mb"]]
    else:
        a += ["-m", "%dM" % k["ram_mb"]]
    # disk
    aio = "threads" if k["cache"] != "none" and k["aio"] == "native" else k["aio"]
    for i in range(k["iothreads"]):
        a += ["-object", "iothread,id=io%d" % i]
    a += ["-drive", "if=none,id=d0,file=%s,format=qcow2,cache=%s,aio=%s,discard=unmap,detect-zeroes=unmap" % (disk, k["cache"], aio)]
    if k["iothreads"] > 1:
        dev = {"driver": "virtio-blk-pci", "drive": "d0", "bootindex": 1,
               "iothread-vq-mapping": [{"iothread": "io%d" % i} for i in range(k["iothreads"])]}
        if k["queues"]:
            dev["num-queues"] = k["queues"]
        a += ["-device", json.dumps(dev, separators=(",", ":"))]
    else:
        a += ["-device", "virtio-blk-pci,drive=d0,iothread=io0,bootindex=1" + (",num-queues=%d" % k["queues"] if k["queues"] else "")]
    a += ["-drive", "if=none,id=cd0,media=cdrom,readonly=on,file=%s" % iso, "-device", "ide-cd,drive=cd0,bus=ide.1"]  # -kernel owns bootindex 0
    # net
    n = k["net"]
    if n == "user":
        a += ["-netdev", "user,id=n0"]
    elif n == "passt":
        a += ["-netdev", "passt,id=n0"]
    elif n == "passt-vu":
        a += ["-netdev", "passt,id=n0,vhost-user=on"]
    elif n in ("tap", "tap-vhost"):
        a += ["-netdev", "tap,id=n0,ifname=tap0,script=no,downscript=no,vhost=%s" % ("on" if n == "tap-vhost" else "off")]
    else:
        raise SystemExit("unknown net " + n)
    a += ["-device", "virtio-net-pci,netdev=n0"]
    a += ["-device", "virtio-rng-pci", "-device", "qemu-xhci,id=xhci", "-device", "usb-tablet,bus=xhci.0",
          "-audiodev", "none,id=snd0", "-device", "intel-hda", "-device", "hda-duplex,audiodev=snd0",
          "-device", "virtio-vga,max_hostmem=256M", "-display", "none"]
    return a + control_args(boot, run)


def control_args(boot, run):
    kern, initrd, append = boot
    return ["-kernel", kern, "-initrd", initrd, "-append", append,
            "-qmp", "unix:%s,server=on,wait=off" % run["qmp"],
            "-device", "virtio-serial-pci,id=vser0",
            "-chardev", "socket,path=%s,server=on,wait=off,id=qga0" % run["qga"],
            "-device", "virtserialport,bus=vser0.0,chardev=qga0,name=org.qemu.guest_agent.0",
            "-serial", "file:%s" % run["serial"]]


def opt_get(val, key):
    m = re.search(r"(?:^|,)%s=([^,]*)" % re.escape(key), val)
    return m.group(1) if m else None


def opt_set(val, key, new):
    return re.sub(r"((?:^|,)%s=)([^,]*)" % re.escape(key), lambda m: m.group(1) + new.replace(",", ",,"), val, count=1)


def argv_from_file(path, disk, iso, boot, run, work, keep_disk=False):
    """Take the argv VMForge generated (one arg per line; optional first line = QEMU binary) and make it
    benchable: headless, our QMP/QGA/serial, direct kernel boot of the bench ISO, the bench disk instead
    of the VM's own disk (unless keep_disk), EFI vars copied (never written in place), no TPM."""
    lines = [l.rstrip("\n") for l in open(path) if l.strip() and not l.startswith("#")]
    binary = None
    if lines and not lines[0].startswith("-"):
        binary, lines = lines[0], lines[1:]
    lines = [l.replace("{DISK}", disk).replace("{ISO}", iso) for l in lines]
    flags = {"-nodefaults", "-no-user-config", "-enable-kvm", "-no-hpet", "-S", "-daemonize", "-snapshot",
             "-no-reboot", "-no-shutdown", "-nographic", "-full-screen"}
    pairs, i = [], 0
    while i < len(lines):
        if lines[i] in flags or i + 1 >= len(lines):
            pairs.append((lines[i], None))
            i += 1
        else:
            pairs.append((lines[i], lines[i + 1]))
            i += 2
    # chardevs feeding a guest-agent port: we attach our own agent channel instead
    qga_chr = {opt_get(v, "chardev") for o, v in pairs if o == "-device" and v and "org.qemu.guest_agent.0" in v}
    out, notes, saw_d0 = [], [], False
    drop = {"-display", "-vnc", "-qmp", "-monitor", "-serial", "-spice", "-pidfile", "-D", "-kernel", "-initrd", "-append"}
    for o, v in pairs:
        if o in ("-daemonize", "-snapshot", "-nographic", "-full-screen") or o in drop:
            continue
        if o == "-tpmdev" or (o == "-chardev" and "chrtpm" in v) or (o == "-device" and v.startswith("tpm-")):
            if o == "-tpmdev":
                notes.append("TPM removed (needs a running swtpm)")
            continue
        if o == "-chardev" and opt_get("x," + v, "id") in qga_chr:
            continue
        if o == "-device" and "org.qemu.guest_agent.0" in v:
            notes.append("VMForge's own guest-agent channel replaced by the harness one")
            continue
        if o == "-device":
            v = re.sub(r",bootindex=0(?=,|$)", "", v)  # -kernel takes boot slot 0
        if o == "-drive":
            if opt_get(v, "if") == "pflash" and opt_get(v, "readonly") != "on" and opt_get(v, "file"):
                src = opt_get(v, "file").replace(",,", ",")
                dst = os.path.join(run["dir"], "efivars-copy")
                shutil.copyfile(src, dst)
                v = opt_set(v, "file", dst)
                notes.append("EFI vars copied from %s (original untouched)" % src)
            elif opt_get(v, "id") == "d0":
                saw_d0 = True
                if not keep_disk:
                    notes.append("disk d0 -> bench qcow2 (was %s)" % opt_get(v, "file"))
                    v = opt_set(v, "file", disk)
                    if opt_get(v, "format"):
                        v = opt_set(v, "format", "qcow2")
            elif opt_get(v, "media") == "cdrom":
                v = opt_set(v, "file", iso)
        out += [o] if v is None else [o, v]
    if not saw_d0:
        notes.append("no drive id=d0 in argv: added bench disk as virtio-blk (disk numbers then reflect the harness, not VMForge)")
        out += ["-drive", "if=none,id=benchd,file=%s,format=qcow2,cache=none,aio=io_uring" % disk, "-device", "virtio-blk-pci,drive=benchd"]
    if not any(opt_get(x, "media") == "cdrom" for x in out):
        out += ["-drive", "if=none,id=benchcd,media=cdrom,readonly=on,file=%s" % iso, "-device", "ide-cd,drive=benchcd,bus=ide.4"]
    out += ["-display", "none"] + control_args(boot, run)
    return binary, out, notes


# ============================================================== VM lifecycle
class Vm:
    def __init__(self, name, argv, run, net, binary=None):
        self.name, self.argv, self.run, self.net = name, argv, run, net
        self.binary = binary or QEMU
        self.p = None
        self.qmp = self.qga = None
        self.server = None

    def start(self):
        cmd = [self.binary] + self.argv
        if self.net.startswith("tap"):
            # Rootless tap: user+net namespace with a tap0 we own; the host peer runs inside it too.
            inner = ("set -e; ip link set lo up; ip tuntap add tap0 mode tap; ip addr add %s/24 dev tap0; "
                     "ip link set tap0 up; %s %s netserver --bind %s --port 5201 & exec \"$@\"") % (
                TAP_HOST, shlex.quote(sys.executable), shlex.quote(os.path.abspath(__file__)), TAP_HOST)
            cmd = ["unshare", "-Urn", "--", "sh", "-c", inner, "sh"] + cmd
        self.logf = open(self.run["log"], "w")
        self.logf.write(" ".join(shlex.quote(c) for c in cmd) + "\n\n")
        self.logf.flush()
        self.helpers_before = helper_pids()
        self.t0 = time.monotonic()
        self.p = subprocess.Popen(cmd, stdout=self.logf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
        LIVE.append(self.p)
        path = self.wait_sock(self.run["qmp"], 30)
        for attempt in range(100):  # the socket file appears before QEMU listens/accepts
            try:
                self.qmp = Qmp(path)
                break
            except (OSError, RuntimeError):
                if attempt == 99 or self.p.poll() is not None:
                    raise
                time.sleep(0.05)

    def wait_sock(self, path, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.p.poll() is not None:
                raise RuntimeError("QEMU exited rc=%s, see %s:\n%s" % (self.p.returncode, self.run["log"], read(self.run["log"])[-1500:]))
            if os.path.exists(path):
                return path
            time.sleep(0.01)
        raise TimeoutError("socket %s did not appear" % path)

    def wait_agent(self, timeout=180):
        """Seconds from QEMU spawn until the guest agent answers guest-sync (≈ userspace up)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.p.poll() is not None:
                raise RuntimeError("QEMU exited during boot, see " + self.run["log"])
            try:
                if self.qga is None:
                    self.qga = Qga(self.run["qga"])
                if self.qga.sync(0.5):
                    t = time.monotonic() - self.t0
                    self.qga.cmd("guest-ping")
                    return t
            except (OSError, ConnectionError):
                if self.qga:
                    self.qga.close()
                self.qga = None
                time.sleep(0.1)
        raise TimeoutError("guest agent did not come up in %ss (serial log: %s)" % (timeout, self.run["serial"]))

    @property
    def pid(self):
        return self.p.pid  # unshare wrapper execs QEMU, so the pid is QEMU's

    def vcpu_threads(self):
        return [c["thread-id"] for c in self.qmp.cmd("query-cpus-fast")]

    def stop(self):
        if not self.p:
            return
        try:
            if self.qga:
                self.qga.close()
            if self.qmp:
                self.qmp.cmd("quit", timeout=5)
        except Exception:  # noqa: BLE001
            pass
        try:
            self.p.wait(10)
        except subprocess.TimeoutExpired:
            pass
        kill_group(self.p)
        if self.qmp:
            self.qmp.close()
        self.logf.close()
        if self.p in LIVE:
            LIVE.remove(self.p)


def kill_group(p):
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(p.pid, sig)
        except ProcessLookupError:
            return
        try:
            p.wait(3)
        except subprocess.TimeoutExpired:
            continue
        # the group may still hold children (passt, netserver) after QEMU itself exited
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def cleanup_all(*_):
    for p in list(LIVE):
        kill_group(p)
    if _:
        sys.exit(130)


# ============================================================== measurements
def mem_stats(pid):
    r = {}
    for l in read("/proc/%d/smaps_rollup" % pid, "").splitlines():
        m = re.match(r"(\w+):\s+(\d+) kB", l)
        if m and m.group(1) in ("Rss", "Pss_Anon", "Pss_Shmem", "AnonHugePages", "ShmemPmdMapped", "FilePmdMapped", "Shared_Hugetlb", "Private_Hugetlb"):
            r[m.group(1) + "_MiB"] = round(int(m.group(2)) / 1024, 1)
    for l in read("/proc/%d/status" % pid, "").splitlines():
        m = re.match(r"(RssAnon|RssShmem|RssFile|VmHWM):\s+(\d+) kB", l)
        if m:
            r[m.group(1) + "_MiB"] = round(int(m.group(2)) / 1024, 1)
    r["threads"] = len(os.listdir("/proc/%d/task" % pid)) if os.path.exists("/proc/%d/task" % pid) else None
    return r


def helper_pids():
    """passt daemonizes (own session), so helpers are found by name + 'appeared after QEMU start'."""
    return {p for p in os.listdir("/proc") if p.isdigit() and read("/proc/%s/comm" % p, "").startswith(("passt", "pasta"))}


def side_rss(vm):
    """RSS of helper processes started with this VM (QEMU's session, passt), MiB."""
    out = {}
    mine = helper_pids() - vm.helpers_before
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == vm.pid:
            continue
        try:
            if os.getsid(int(pid)) != vm.p.pid and pid not in mine:
                continue
            comm = read("/proc/%s/comm" % pid)
            m = re.search(r"VmRSS:\s+(\d+)", read("/proc/%s/status" % pid, ""))
            if m:
                out[comm] = out.get(comm, 0) + round(int(m.group(1)) / 1024, 1)
        except OSError:
            continue
    return out


GBENCH = None


def gbench():
    global GBENCH
    if GBENCH is None:
        GBENCH = open(os.path.join(HERE, "guest", "gbench.py"), "rb").read()
    return GBENCH


def gpy(qga, *args, timeout=300):
    rc, out, err = qga.exec(["/usr/bin/python3", "-"] + [str(a) for a in args], stdin=gbench(), timeout=timeout)
    if rc != 0:
        raise RuntimeError("gbench %s failed: %s %s" % (args, out[-1000:], err[-1500:]))
    return json.loads(out.strip().splitlines()[-1])


def power_state():
    """AC / EPP / tuned profile + a 0.5 s host single-thread sha256 probe (MB/s). Laptop power
    transitions (unplugging AC switches tuned to *-battery and EPP to balance_power) change guest
    CPU speed by ~40%; this is recorded per variant so such runs can be spotted and discarded."""
    import hashlib
    buf = b"\x5a" * (1 << 20)
    t0, n = time.perf_counter(), 0
    while time.perf_counter() - t0 < 0.5:
        hashlib.sha256(buf).digest()
        n += 1
    ac = sh("cat /sys/class/power_supply/A*/online 2>/dev/null | head -1")
    return {"ac": ac, "epp": read("/sys/devices/system/cpu/cpu0/cpufreq/energy_performance_preference"),
            "profile": sh("tuned-adm active 2>/dev/null | sed 's/.*: //' || powerprofilesctl get 2>/dev/null"),
            "host_sha256_MBps": round(n / (time.perf_counter() - t0))}


def pkg_temp():
    for z in sorted(os.listdir("/sys/class/thermal")):
        if read("/sys/class/thermal/%s/type" % z, "") == "x86_pkg_temp":
            return int(read("/sys/class/thermal/%s/temp" % z, "0")) // 1000
    return None


def loadavg():
    """Host context at the end of a workload: 1-min load average and CPU package temperature."""
    n = sum(1 for p in os.listdir("/proc") if p.isdigit() and read("/proc/%s/comm" % p, "").startswith("qemu-system"))
    return "%s / %s°C / %d qemu" % (read("/proc/loadavg", "?").split()[0], pkg_temp(), n)


DISK_TESTS = [  # (label, op, bs, jobs)
    ("seqwrite 1M QD1 MB/s", "seqwrite", 1 << 20, 1),
    ("seqread 1M QD1 MB/s", "seqread", 1 << 20, 1),
    ("randread 4k QD1 IOPS", "randread", 4096, 1),
    ("randread 4k QD8 IOPS", "randread", 4096, 8),
    ("randwrite 4k QD1 IOPS", "randwrite", 4096, 1),
    ("randwrite 4k QD8 IOPS", "randwrite", 4096, 8),
]


def wl_disk(vm, res, reps, secs):
    q = vm.qga
    dev = None
    for l in q.run("lsblk -bdno NAME,SIZE,TYPE").splitlines():
        name, size, typ = l.split()[:3]
        if typ == "disk" and int(size) == DISK_SIZE:
            dev = "/dev/" + name
    if not dev:
        raise RuntimeError("bench disk not found in guest")
    t = time.monotonic()
    r = gpy(q, "disk", dev, "prefill", 1 << 20, 1, 0, REGION)
    res["disk_prefill_MBps"] = r["MBps"]  # first touch: qcow2 cluster + host fs allocation
    log("  prefill %.0f MB/s" % r["MBps"])
    for rep in range(reps):
        for label, op, bs, jobs in DISK_TESTS:
            r = gpy(q, "disk", dev, op, bs, jobs, secs, REGION)
            val = r["MBps"] if "MB/s" in label else r["iops"]
            res.setdefault("disk", {}).setdefault(label, []).append(round(val, 1))
            if "lat_us_p50" in r and jobs == 1:
                res["disk"].setdefault(label.replace("IOPS", "p50 lat us"), []).append(round(r["lat_us_p50"], 1))
                res["disk"].setdefault(label.replace("IOPS", "p99 lat us"), []).append(round(r["lat_us_p99"], 1))
    res.setdefault("loadavg", {})["disk"] = loadavg()
    res["disk_wall_s"] = round(time.monotonic() - t, 1)


def wl_cpu(vm, res, reps, secs, memlat_bin):
    q = vm.qga
    res.setdefault("cpu", {})
    if memlat_bin and not getattr(vm, "memlat_uploaded", False):
        q.write_file("/tmp/memlat", open(memlat_bin, "rb").read())
        vm.memlat_uploaded = True
    q.run("head -c 32M /dev/urandom | base64 -w 76 > /dev/shm/xzin")
    sampler = PlacementSampler(vm.pid, vm.vcpu_threads())
    try:
        cpu_reps(q, res, reps, secs, memlat_bin)
    finally:
        res["vcpu_on_E_pct"] = sampler.stop()
    res.setdefault("loadavg", {})["cpu"] = loadavg()


def cpu_reps(q, res, reps, secs, memlat_bin):
    for rep in range(reps):
        for label, multi in (("openssl sha256 1 thread MB/s", 0), ("openssl sha256 4 procs MB/s", 4)):
            out = q.run("openssl speed -seconds %d -bytes 16384 %s -evp sha256 2>/dev/null" % (secs, "-multi %d" % multi if multi else ""), timeout=120)
            vals = re.findall(r"([\d.]+)k\s*$", out, re.M)
            if not vals:
                raise RuntimeError("openssl output unparsed: " + out[-500:])
            res["cpu"].setdefault(label, []).append(round(float(vals[-1]) / 1000, 1))
        out = q.run("a=$(date +%s%N); xz -T4 -3 -c /dev/shm/xzin > /dev/null; b=$(date +%s%N); echo $(( (b-a)/1000000 ))", timeout=300)
        res["cpu"].setdefault("xz -T4 -3 32MiB-b64 s", []).append(round(int(out.split()[-1]) / 1000, 2))
        if memlat_bin:
            r = json.loads(q.run("/tmp/memlat 1024 20000000", timeout=120).strip().splitlines()[-1])
            res["cpu"].setdefault("memlat 1GiB chase ns", []).append(r["ns_per_access"])


def wl_net(vm, res, reps, secs):
    q = vm.qga
    if vm.net.startswith("tap"):
        # No DHCP on our namespace tap: static address (networkd would otherwise keep retrying DHCP).
        q.run("systemctl stop systemd-networkd.socket systemd-networkd 2>/dev/null; "
              "i=$(ls /sys/class/net | grep -v '^lo$' | head -1); ip link set $i up; ip addr flush dev $i; "
              "ip addr add %s/24 dev $i" % TAP_GUEST)
        host, port = TAP_HOST, 5201
        deadline = time.monotonic() + 15
        while True:  # wait for the namespace peer (ARP / listen)
            rc, _, _ = q.exec(["/bin/sh", "-c", "ping -c1 -W1 %s >/dev/null" % host])
            if rc == 0 or time.monotonic() > deadline:
                break
    else:
        route = wait_route(vm)
        if not route:
            raise RuntimeError("guest got no default route (DHCP)")
        gw = route.split()[2]
        host = "10.0.2.2" if vm.net == "user" else gw
        port = vm.server.port
    res["net_peer"] = "%s:%s" % (host, port)
    res.setdefault("net", {})
    gpy(q, "net", host, port, "down", 1)  # warm-up (ARP, TCP slow start, passt flow table)
    for rep in range(reps):
        for label, op in (("guest<-host TCP Mbit/s", "down"), ("guest->host TCP Mbit/s", "up"), ("TCP RR p50 us", "rr")):
            r = gpy(q, "net", host, port, op, secs if op != "rr" else max(2, secs // 2))
            res["net"].setdefault(label, []).append(round(r["Mbps"] if op != "rr" else r["rtt_us_p50"], 1))
            if op == "rr":
                res["net"].setdefault("TCP RR p99 us", []).append(round(r["rtt_us_p99"], 1))
    res.setdefault("loadavg", {})["net"] = loadavg()
    res["net_side_rss_MiB"] = side_rss(vm)


def pin_vcpus(vm, mode):
    cpus = PIN_SETS[mode]
    tids = vm.vcpu_threads()
    for tid, c in zip(tids, cpus):
        os.sched_setaffinity(tid, {c})
    return dict(zip(tids, cpus))


def wait_route(vm, timeout=40):
    route = ""
    deadline = time.monotonic() + timeout
    while not route and time.monotonic() < deadline:
        route = vm.qga.run("ip -4 route show default | head -1").strip()
        if not route:
            time.sleep(0.2)
    return route


class PlacementSampler:
    """Samples which host CPU each running vCPU thread is on (/proc/<pid>/task/<tid>/stat field 39),
    to see how often the hybrid scheduler puts busy vCPUs on E-cores when they are not pinned."""

    def __init__(self, pid, tids, period=0.02):
        self.pid, self.tids, self.period = pid, tids, period
        self.e = set(cpulist(read("/sys/devices/cpu_atom/cpus", "")))
        self.counts = {"P": 0, "E": 0}
        self.stop_ev = threading.Event()
        self.t = threading.Thread(target=self.loop, daemon=True)
        self.t.start()

    def loop(self):
        while not self.stop_ev.wait(self.period):
            for tid in self.tids:
                st = read("/proc/%d/task/%d/stat" % (self.pid, tid), "")
                if not st:
                    continue
                f = st[st.rindex(")") + 2:].split()
                if f[0] != "R":
                    continue
                self.counts["E" if int(f[36]) in self.e else "P"] += 1

    def stop(self):
        self.stop_ev.set()
        self.t.join()
        n = self.counts["P"] + self.counts["E"]
        return round(100.0 * self.counts["E"] / n, 1) if n else None


def cpulist(s):
    out = []
    for part in s.split(","):
        if "-" in part:
            a, b = part.split("-")
            out += range(int(a), int(b) + 1)
        elif part.strip():
            out.append(int(part))
    return out


# ============================================================== runner
def build_memlat(work):
    src = os.path.join(HERE, "guest", "memlat.c")
    out = os.path.join(work, "memlat")
    if not os.path.exists(out) or os.path.getmtime(out) < os.path.getmtime(src):
        r = subprocess.run(["cc", "-O2", "-o", out, src], capture_output=True, text=True)
        if r.returncode != 0:
            log("memlat build failed (skipping memlat):", r.stderr[-500:])
            return None
    return out


def make_disk(dir_, nocow):
    os.makedirs(dir_, exist_ok=True)
    path = os.path.join(dir_, "bench.qcow2")
    if os.path.exists(path):
        os.unlink(path)
    # +C / -C only affect files created afterwards; set it explicitly both ways so a CoW variant
    # never inherits NOCOW from a parent directory (VMForge stage 4 sets +C on its VM dirs).
    subprocess.run(["chattr", "+C" if nocow else "-C", dir_], check=False, stderr=subprocess.DEVNULL)
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-o", "cluster_size=64k,lazy_refcounts=on,preallocation=metadata", path, str(DISK_SIZE)], check=True)
    return path


def disk_attr(path):
    """'NOCOW' / 'CoW' (btrfs) or '' when lsattr cannot tell."""
    try:
        out = subprocess.run(["lsattr", "-d", path], capture_output=True, text=True, check=True).stdout.split()
    except (OSError, subprocess.CalledProcessError):
        return ""
    return "NOCOW" if out and "C" in out[0] else "CoW"


def run_variant(name, knobs, workloads, args, boot, memlat_bin, argv_file=None):
    k = dict(BASE, **knobs)
    rundir = os.path.join(args.work, "run-" + name)
    shutil.rmtree(rundir, ignore_errors=True)
    os.makedirs(rundir)
    sockdir = os.path.join(os.environ.get("XDG_RUNTIME_DIR") or args.work, "vmforge-bench-%d" % os.getpid())
    os.makedirs(sockdir, exist_ok=True)
    run = {"dir": rundir, "qmp": os.path.join(sockdir, "qmp.sock"), "qga": os.path.join(sockdir, "qga.sock"),
           "serial": os.path.join(rundir, "serial.log"), "log": os.path.join(rundir, "qemu.log")}
    for s in ("qmp", "qga"):
        if os.path.exists(run[s]):
            os.unlink(run[s])
    disk = make_disk(os.path.join(args.work, "disk-nocow" if k["nocow"] else "disk"), k["nocow"])
    binary, notes = None, []
    attr = disk_attr(disk)
    if attr:
        notes.append("bench disk %s (%s)" % (attr, os.path.dirname(disk)))
    if argv_file:
        binary, argv, file_notes = argv_from_file(argv_file, disk, args.iso, boot, run, args.work, args.keep_disk)
        notes += file_notes
        net = "user"
        for i, a in enumerate(argv):
            if a == "-netdev" and i + 1 < len(argv):
                net = {"passt": "passt", "tap": "tap", "user": "user", "bridge": "bridge"}.get(argv[i + 1].split(",")[0], "other")
        k["net"] = net
    else:
        argv = build_argv(k, disk, args.iso, boot, run)
    res = {"host_state": power_state(), "name": name, "knobs": k, "argv": [binary or QEMU] + argv, "notes": notes, "workloads": workloads}
    vm = Vm(name, argv, run, k["net"], binary)
    if k["net"] in ("user", "passt", "passt-vu", "other"):
        vm.server = NetServer("127.0.0.1")
    try:
        log("[%s] start" % name)
        vm.start()
        res["boot_s"] = round(vm.wait_agent(), 2)
        log("[%s] agent up after %.2fs" % (name, res["boot_s"]))
        res["guest_kernel"] = vm.qga.run("uname -r").strip()
        if not k["net"].startswith("tap") and wait_route(vm):
            res["net_up_s"] = round(time.monotonic() - vm.t0, 2)  # DHCP lease (approximate, polled)
        if k["pin"]:
            res["pinning"] = pin_vcpus(vm, k["pin"])
        if "mem" in workloads:
            time.sleep(args.idle)
            res["mem_idle"] = mem_stats(vm.pid)
        for w in workloads:
            if w == "disk":
                wl_disk(vm, res, args.reps, args.secs)
            elif w == "cpu":
                wl_cpu(vm, res, args.reps, args.secs, memlat_bin)
            elif w == "net":
                wl_net(vm, res, args.reps, args.secs)
            if w in ("disk", "cpu", "net"):
                log("[%s] %s done" % (name, w))
        res["mem_end"] = mem_stats(vm.pid)
    except Exception as e:  # noqa: BLE001
        res["error"] = "%s: %s" % (type(e).__name__, e)
        log("[%s] ERROR %s" % (name, res["error"]))
    finally:
        vm.stop()
        if vm.server:
            vm.server.close()
        os.unlink(disk)
        shutil.rmtree(sockdir, ignore_errors=True)
    if "boot" in workloads and args.boot_reps > 1 and "error" not in res:
        boots = [res["boot_s"]]
        for i in range(args.boot_reps - 1):
            boots.append(boot_only(name, k, args, boot, run, argv_file))
        res["boot_s_all"] = boots
    return res


def boot_only(name, k, args, boot, run, argv_file):
    disk = make_disk(os.path.join(args.work, "disk-nocow" if k["nocow"] else "disk"), k["nocow"])
    for s in ("qmp", "qga"):
        os.makedirs(os.path.dirname(run[s]), exist_ok=True)
        if os.path.exists(run[s]):
            os.unlink(run[s])
    if argv_file:
        binary, argv, _ = argv_from_file(argv_file, disk, args.iso, boot, run, args.work, args.keep_disk)
    else:
        binary, argv = None, build_argv(k, disk, args.iso, boot, run)
    vm = Vm(name, argv, run, k["net"], binary)
    try:
        vm.start()
        t = round(vm.wait_agent(), 2)
        log("[%s] extra boot %.2fs" % (name, t))
        return t
    finally:
        vm.stop()
        os.unlink(disk)
        shutil.rmtree(os.path.dirname(run["qmp"]), ignore_errors=True)


# ============================================================== report
def stat(vals):
    vals = [v for v in vals if v is not None]
    if not vals:
        return "—"
    med = statistics.median(vals)
    if len(vals) == 1:
        return fmt(med)
    return "%s (%s–%s)" % (fmt(med), fmt(min(vals)), fmt(max(vals)))


def fmt(v):
    if isinstance(v, float) and abs(v) < 100:
        return "%.2f" % v if abs(v) < 10 else "%.1f" % v
    return "%d" % round(v)


def report(host, results, path, title):
    L = ["# %s" % title, "", "Generated by `tools/bench/bench.py` on %s. Values: **median (min–max)** over the" % host["date"],
         "in-boot repetitions; boot time over cold boots where several were run.", "", "## Host", "", "| | |", "|---|---|"]
    for key, v in host.items():
        L.append("| %s | `%s` |" % (key, v))
    states = {(r.get("host_state", {}).get("ac"), r.get("host_state", {}).get("epp")) for r in results}
    if len(states) > 1:
        L[1:1] = ["", "> **WARNING: host power state changed during this run (%s). Results across that change are not" % sorted(states),
                  "> comparable; see the host-state column.**"]
    L += ["", "## Variants", "", "| variant | what changes | boot s | host state before (AC / EPP / host sha256 MB/s) | errors |", "|---|---|---|---|---|"]
    for r in results:
        b = stat(r.get("boot_s_all") or [r.get("boot_s")]) if r.get("boot_s") else "—"
        hs = r.get("host_state", {})
        L.append("| %s | %s | %s | %s / %s / %s | %s |" % (r["name"], r.get("desc", ""), b, hs.get("ac"), hs.get("epp"), hs.get("host_sha256_MBps"), r.get("error", "")))

    def table(section, heading, names=None):
        rows = [r for r in results if section in r and (names is None or r["name"] in names)]
        if not rows:
            return
        labels = []
        for r in rows:
            for lb in r[section]:
                if lb not in labels:
                    labels.append(lb)
        L.extend(["", "## " + heading, "", "| variant | " + " | ".join(labels) + " | host load / pkg temp / QEMUs running |", "|---" * (len(labels) + 2) + "|"])
        for r in rows:
            L.append("| %s | %s | %s |" % (r["name"], " | ".join(stat(r[section].get(lb, [])) for lb in labels), r.get("loadavg", {}).get(section, "")))

    table("disk", "Disk (virtio-blk, 8 GiB qcow2, 1 GiB region, O_DIRECT in guest)")
    rows = [r for r in results if "disk_prefill_MBps" in r]
    if rows:
        L += ["", "First-touch sequential write (qcow2 cluster + host fs allocation), MB/s: " +
              ", ".join("%s %d" % (r["name"], r["disk_prefill_MBps"]) for r in rows)]
    table("cpu", "CPU / memory latency (in guest)")
    table("net", "Network (guest ↔ host peer, single TCP stream)")
    rows = [r for r in results if "net_side_rss_MiB" in r or "net_up_s" in r]
    if rows:
        L += ["", "| variant | peer | net up after start s | helper RSS MiB |", "|---|---|---|---|"]
        for r in rows:
            L.append("| %s | %s | %s | %s |" % (r["name"], r.get("net_peer", ""), r.get("net_up_s", "—"), r.get("net_side_rss_MiB", {}) or "—"))
    rows = [r for r in results if "mem_idle" in r or "mem_end" in r]
    if rows:
        keys = ["Rss_MiB", "RssAnon_MiB", "RssShmem_MiB", "AnonHugePages_MiB", "ShmemPmdMapped_MiB", "threads"]
        L += ["", "## QEMU host memory (MiB; idle = %s s after agent up, end = after workloads)" % host.get("idle_s", "?"), "",
              "| variant | when | " + " | ".join(keys) + " |", "|---" * (len(keys) + 2) + "|"]
        for r in rows:
            for when in ("mem_idle", "mem_end"):
                if when in r:
                    L.append("| %s | %s | %s |" % (r["name"], when[4:], " | ".join(str(r[when].get(k, "")) for k in keys)))
    L += ["", "## Exact argv per variant", ""]
    for r in results:
        L += ["<details><summary>%s</summary>" % r["name"], "", "```", " \\\n  ".join(shlex.quote(a) for a in r["argv"]), "```"]
        if r.get("notes"):
            L += ["", "Notes: " + "; ".join(r["notes"])]
        if r.get("pinning"):
            L += ["", "Pinning (vCPU tid → host CPU): %s" % r["pinning"]]
        L += ["", "</details>", ""]
    with open(path, "w") as f:
        f.write("\n".join(L) + "\n")


# ============================================================== main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--iso", default=DEFAULT_ISO, help="Arch Linux live ISO (read-only)")
    ap.add_argument("--work", default=DEFAULT_WORK, help="scratch dir for qcow2/logs; put it on the same fs as real VM disks")
    ap.add_argument("--only", help="comma-separated variant names from the matrix")
    ap.add_argument("--list", action="store_true", help="list matrix variants and exit")
    ap.add_argument("--argv-file", action="append", default=[],
                    help="run a variant from a QEMU argv file (one arg per line), e.g. VMForge builder output; "
                         "repeatable (variant name = file name without extension)")
    ap.add_argument("--nocow", default="",
                    help="with --argv-file: comma-separated variant names whose bench disk lives in the btrfs +C "
                         "(NOCOW) dir; the others get a CoW dir")
    ap.add_argument("--argv-workloads", default="boot,mem,disk,cpu,net")
    ap.add_argument("--keep-disk", action="store_true", help="with --argv-file: do not swap drive d0 for the bench disk (DANGEROUS: writes to it)")
    ap.add_argument("--reps", type=int, default=3, help="repetitions of each measurement inside a boot")
    ap.add_argument("--secs", type=int, default=4, help="seconds per timed test")
    ap.add_argument("--boot-reps", type=int, default=3, help="cold boots for variants with the 'boot' workload")
    ap.add_argument("--idle", type=float, default=10, help="seconds to idle before the idle RSS sample")
    ap.add_argument("--out", help="results markdown path (default results/<date>-<tag>.md)")
    ap.add_argument("--tag", default="baseline")
    ap.add_argument("--keep-work", action="store_true", help="keep the work dir (logs) afterwards")
    sub = ap.add_subparsers(dest="sub")
    ns = sub.add_parser("netserver", help=argparse.SUPPRESS)
    ns.add_argument("--bind", default="127.0.0.1")
    ns.add_argument("--port", type=int, default=5201)
    args = ap.parse_args()
    if args.sub == "netserver":
        return netserver_main(args.bind, args.port)
    if args.list:
        for n, kn, wl, d in MATRIX:
            print("%-14s %-28s %s" % (n, ",".join(wl), d))
        return
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        raise SystemExit("/dev/kvm not accessible")
    signal.signal(signal.SIGTERM, cleanup_all)
    signal.signal(signal.SIGINT, cleanup_all)
    os.makedirs(args.work, exist_ok=True)
    host = host_info(args.work)
    host["idle_s"] = args.idle
    host["reps_x_secs"] = "%d x %ds" % (args.reps, args.secs)
    boot = iso_boot_files(args.iso, args.work)
    memlat = build_memlat(args.work)
    argv_of = {}
    if args.argv_file:
        nocow = {n for n in args.nocow.split(",") if n}
        todo = []
        for path in args.argv_file:
            name = os.path.splitext(os.path.basename(path))[0] if len(args.argv_file) > 1 else "custom"
            if name in argv_of:
                raise SystemExit("duplicate argv variant name " + name)
            argv_of[name] = path
            nc = name in nocow or os.path.splitext(os.path.basename(path))[0] in nocow
            todo.append((name, {"nocow": nc}, args.argv_workloads.split(","),
                         "from %s, disk on %s" % (path, "NOCOW" if nc else "CoW")))
    else:
        only = set(args.only.split(",")) if args.only else None
        todo = [m for m in MATRIX if only is None or m[0] in only]
    results = []
    stamp = datetime.date.today().isoformat()
    out = args.out or os.path.join(HERE, "results", "%s-%s.md" % (stamp, args.tag))
    os.makedirs(os.path.dirname(out), exist_ok=True)
    t0 = time.monotonic()
    try:
        for name, knobs, wl, desc in todo:
            r = run_variant(name, knobs, wl, args, boot, memlat, argv_of.get(name))
            if results and (r["host_state"]["ac"], r["host_state"]["epp"]) != (results[0]["host_state"]["ac"], results[0]["host_state"]["epp"]):
                log("WARNING: host power state changed: %s -> %s" % (results[0]["host_state"], r["host_state"]))
            r["desc"] = desc
            results.append(r)
            with open(out[:-3] + ".json", "w") as f:
                json.dump({"host": host, "results": results}, f, indent=1)
            report(host, results, out, "VMForge benchmark — %s" % args.tag)
    finally:
        cleanup_all()
        if not args.keep_work:
            for d in os.listdir(args.work):
                if d.startswith(("disk", "run-")):
                    shutil.rmtree(os.path.join(args.work, d), ignore_errors=True)
    host["loadavg_end"] = read("/proc/loadavg")
    host["matrix_wall_min"] = round((time.monotonic() - t0) / 60, 1)
    report(host, results, out, "VMForge benchmark — %s" % args.tag)
    with open(out[:-3] + ".json", "w") as f:
        json.dump({"host": host, "results": results}, f, indent=1)
    log("wrote", out)


if __name__ == "__main__":
    main()
