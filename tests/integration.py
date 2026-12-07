"""Integration tests for ustack: the Linux kernel is the other host.

ustack serves 192.168.77.2 on a TAP device; the kernel's side of the device
gets 192.168.77.1. Then ordinary sockets talk to the stack: ping, UDP and
TCP echo, a large transfer, many connections at once, a refused
connection, and a transfer with 10% of frames dropped in each direction.

Usage (as root): python3 tests/integration.py ./ustack [wrapper...]
"""
import fcntl
import hashlib
import os
import socket
import struct
import subprocess
import sys
import threading
import time

APP = sys.argv[1]
WRAPPER = sys.argv[2:]
SLOW = 5 if WRAPPER else 1
TAP = "ustap0"
HOST_IP, STACK_IP = "192.168.77.1", "192.168.77.2"
failures = []

if os.geteuid() != 0:
    sys.exit("these tests need root: run them with sudo (make integration-test does)")


def check(name, ok, detail=""):
    print(("ok:   " if ok else "FAIL: ") + name + ("" if ok else f"\n{detail}"))
    if not ok:
        failures.append(name)


def configure_host_side():
    """ip addr add 192.168.77.1/24 dev ustap0; ip link set ustap0 up, by ioctl."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def ifreq_addr(ip):
        sin = struct.pack("H2s4s8s", socket.AF_INET, b"\0\0", socket.inet_aton(ip), b"\0" * 8)
        return struct.pack("16s16s8s", TAP.encode(), sin, b"\0" * 8)

    fcntl.ioctl(s, 0x8916, ifreq_addr(HOST_IP))          # SIOCSIFADDR
    fcntl.ioctl(s, 0x891C, ifreq_addr("255.255.255.0"))  # SIOCSIFNETMASK
    req = struct.pack("16sH22s", TAP.encode(), 0, b"\0" * 22)
    flags = struct.unpack("16sH22s", fcntl.ioctl(s, 0x8913, req))[1]  # SIOCGIFFLAGS
    up = struct.pack("16sH22s", TAP.encode(), flags | 0x1 | 0x40, b"\0" * 22)  # IFF_UP, IFF_RUNNING
    fcntl.ioctl(s, 0x8914, up)  # SIOCSIFFLAGS
    s.close()


def start(loss=0):
    args = WRAPPER + [APP, TAP, STACK_IP] + (["-l", str(loss)] if loss else [])
    p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    for _ in range(400):
        if os.path.exists(f"/sys/class/net/{TAP}"):
            break
        time.sleep(0.05)
    configure_host_side()
    time.sleep(0.2)
    return p


def stop(p):
    p.terminate()
    out, err = p.communicate(timeout=120)
    return p.returncode, out, err


def icmp_checksum(data):
    total = 0
    for i in range(0, len(data) - 1, 2):
        total += data[i] << 8 | data[i + 1]
    if len(data) % 2:
        total += data[-1] << 8
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ping(count):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.settimeout(1 * SLOW)
    got = 0
    for seq in range(count):
        payload = b"ustack ping %d" % seq
        body = struct.pack("!BBHHH", 8, 0, 0, 0x4242, seq) + payload
        msg = struct.pack("!BBHHH", 8, 0, icmp_checksum(body), 0x4242, seq) + payload
        s.sendto(msg, (STACK_IP, 0))
        try:
            while True:
                reply, _ = s.recvfrom(2048)
                icmp = reply[20:]
                if icmp[0] == 0 and struct.unpack("!H", icmp[4:6])[0] == 0x4242:
                    got += icmp[8:] == payload
                    break
        except socket.timeout:
            pass
    s.close()
    return got


def tcp_echo(data, timeout=30):
    """Sends data on a new connection while reading the echo; returns it."""
    s = socket.create_connection((STACK_IP, 7), timeout=timeout * SLOW)
    received = bytearray()

    def send():
        s.sendall(data)
        s.shutdown(socket.SHUT_WR)  # our FIN: the stack closes after echoing

    t = threading.Thread(target=send)
    t.start()
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break  # the stack's FIN
        received += chunk
    t.join()
    s.close()
    return bytes(received)


p = start()
try:
    check("ping: 5 echo replies", ping(5) == 5)

    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(2 * SLOW)
    u.sendto(b"over UDP", (STACK_IP, 7))
    check("UDP echo", u.recvfrom(100)[0] == b"over UDP")
    u.close()

    check("TCP echo of a short message, then both sides close",
          tcp_echo(b"hello, stack") == b"hello, stack")

    big = os.urandom(1 << 20)
    t0 = time.time()
    got = tcp_echo(big)
    elapsed = time.time() - t0
    check(f"TCP echo of 1 MiB arrives intact ({elapsed:.2f} s)",
          hashlib.sha256(got).digest() == hashlib.sha256(big).digest(), f"{len(got)} bytes back")

    results = [None] * 20

    def worker(k):
        data = os.urandom(64 * 1024)
        results[k] = tcp_echo(data) == data

    threads = [threading.Thread(target=worker, args=(k,)) for k in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    check("20 connections at once, 64 KiB each", all(results), str(results))

    try:
        socket.create_connection((STACK_IP, 80), timeout=2 * SLOW)
        refused = False
    except ConnectionRefusedError:
        refused = True
    check("a connection to a closed port is refused (RST)", refused)
finally:
    rc, out, err = stop(p)
print("---- ustack's counters ----")
print(out, end="")

p = start(loss=10)
try:
    data = os.urandom(128 * 1024)
    t0 = time.time()
    got = tcp_echo(data, timeout=120)
    elapsed = time.time() - t0
    check(f"with 10% of frames lost each way, 128 KiB still arrive intact ({elapsed:.1f} s)",
          got == data, f"{len(got)} bytes back")
finally:
    rc, out, err = stop(p)
print("---- ustack -l 10, counters ----")
print(out, end="")
retrans = int(out.split("retransmissions ")[1].split()[0]) if "retransmissions" in out else 0
check("the stack retransmitted lost segments", retrans > 0, out)

if failures:
    print(f"{len(failures)} integration test(s) failed.")
    sys.exit(1)
print("All integration tests passed.")
