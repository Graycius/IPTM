#!/usr/bin/env python3
"""Synthetic kernel fixture only. No live policy, remote targets or host changes."""
import json
import os
import shutil
import socket
import subprocess
import sys

def cmd(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=8)

def namespace():
    return os.stat("/proc/self/ns/net").st_ino

def tcp(family, addr, port, source=None):
    with socket.socket(family, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.settimeout(0.7)
        listener.bind((addr, port))
        listener.listen(1)
        with socket.socket(family, socket.SOCK_STREAM) as client:
            client.settimeout(0.7)
            if source:
                client.bind((source, 0))
            try:
                client.connect((addr, port))
            except (TimeoutError, ConnectionRefusedError):
                return False
            with listener.accept()[0]:
                return True

def udp(family, addr, port):
    with socket.socket(family, socket.SOCK_DGRAM) as receiver:
        receiver.bind((addr, port))
        receiver.settimeout(0.7)
        with socket.socket(family, socket.SOCK_DGRAM) as sender:
            sender.sendto(b"IPTM isolated fixture", (addr, port))
        try:
            return receiver.recv(128) == b"IPTM isolated fixture"
        except TimeoutError:
            return False

def established_fixture(binary, family, addr):
    """Prove established traffic survives removal of the NEW allow rule."""
    rule = ["-i", "lo", "-p", "tcp", "--dport", "18445", "-j", "ACCEPT"]
    cmd(binary, "-w", "2", "-A", "INPUT", *rule)
    removed = False
    try:
        with socket.socket(family, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.settimeout(0.7)
            listener.bind((addr, 18445))
            listener.listen(2)
            with socket.socket(family, socket.SOCK_STREAM) as client:
                client.settimeout(0.7)
                client.connect((addr, 18445))
                peer, _ = listener.accept()
                with peer:
                    peer.settimeout(0.7)
                    cmd(binary, "-w", "2", "-D", "INPUT", *rule)
                    removed = True
                    client.sendall(b"IPTM established")
                    received = peer.recv(64) == b"IPTM established"
                    with socket.socket(family, socket.SOCK_STREAM) as fresh:
                        fresh.settimeout(0.7)
                        try:
                            fresh.connect((addr, 18445))
                            blocked = False
                        except (TimeoutError, ConnectionRefusedError):
                            blocked = True
                    return received, blocked
    finally:
        if not removed:
            cmd(binary, "-w", "2", "-D", "INPUT", *rule)

def run_fixture(parent_inode):
    if namespace() == parent_inode or {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("Isolation guard failed; no network mutation performed")
    results = []
    def check(label, actual, expected):
        results.append({"test": label, "status": "PASS" if actual == expected else "FAIL"})
    cmd("ip", "link", "set", "lo", "up")
    for suffix, family, address, binary in (
        ("IPv4", socket.AF_INET, "127.0.0.1", "iptables"),
        ("IPv6", socket.AF_INET6, "::1", "ip6tables"),
    ):
        if not shutil.which(binary):
            results.append({"test": suffix, "status": "SKIP", "reason": "missing tool"})
            continue
        try:
            cmd(binary, "-w", "2", "-P", "INPUT", "DROP")
            cmd(binary, "-w", "2", "-A", "INPUT", "-m", "conntrack",
                "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
            for proto in ("tcp", "udp"):
                cmd(binary, "-w", "2", "-A", "INPUT", "-i", "lo", "-p", proto,
                    "--dport", "18443", "-j", "ACCEPT")
            check(suffix + " TCP allowed", tcp(family, address, 18443), True)
            check(suffix + " TCP blocked", tcp(family, address, 18444), False)
            check(suffix + " UDP allowed", udp(family, address, 18443), True)
            check(suffix + " UDP blocked", udp(family, address, 18444), False)
            established, new_blocked = established_fixture(binary, family, address)
            check(suffix + " established survives rule removal", established, True)
            check(suffix + " new connection blocked after rule removal", new_blocked, True)
        except (OSError, subprocess.SubprocessError) as exc:
            results.append({"test": suffix, "status": "ERROR", "reason": str(exc)[:240]})
    if shutil.which("iptables"):
        try:
            cmd("iptables", "-w", "2", "-I", "INPUT", "1",
                "-s", "127.0.0.4", "-j", "DROP")
            check("source guard positive control", tcp(socket.AF_INET, "127.0.0.1", 18443, "127.0.0.5"), True)
            check("source guard blocks denied source on allowed service", tcp(socket.AF_INET, "127.0.0.1", 18443, "127.0.0.4"), False)
        except (OSError, subprocess.SubprocessError) as exc:
            results.append({"test": "source guard", "status": "ERROR", "reason": str(exc)[:240]})
    if shutil.which("ipset"):
        try:
            old, stage = "iptm_lab_mac", "iptm_lab_stage"
            mac_a, mac_b = "02:00:00:00:00:01", "02:00:00:00:00:02"
            def member(name, mac):
                proc = subprocess.run(["ipset", "test", name, mac],
                    capture_output=True, text=True, timeout=8,
                    env=dict(os.environ, LC_ALL="C"))
                if proc.returncode == 0:
                    return True
                if proc.returncode == 1 and "is NOT in set" in proc.stderr:
                    return False
                raise RuntimeError("IPSet membership query failed: " + proc.stderr[:160])
            for name, mac in ((old, mac_a), (stage, mac_b)):
                cmd("ipset", "create", name, "hash:mac")
                cmd("ipset", "add", name, mac)
            check("MAC staging preserves active membership", member(old, mac_a) and not member(old, mac_b), True)
            cmd("ipset", "swap", old, stage)
            check("MAC swap publishes replacement", member(old, mac_b) and not member(old, mac_a), True)
            check("MAC swap retains previous membership", member(stage, mac_a), True)
            cmd("ipset", "swap", old, stage)
            check("MAC rollback restores membership", member(old, mac_a) and not member(old, mac_b), True)
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            results.append({"test": "MAC IPSet", "status": "ERROR", "reason": str(exc)[:240]})
    else:
        results.append({"test": "MAC IPSet", "status": "SKIP", "reason": "missing tool"})
    if shutil.which("ipset") and shutil.which("iptables"):
        try:
            cmd("ipset", "create", "iptm_lab_test", "hash:ip", "family", "inet")
            cmd("ipset", "add", "iptm_lab_test", "127.0.0.2")
            cmd("iptables", "-w", "2", "-I", "INPUT", "1",
                "-m", "set", "--match-set", "iptm_lab_test", "src", "-j", "DROP")
            check("IPSet nonmember allowed", tcp(socket.AF_INET, "127.0.0.1", 18443, "127.0.0.3"), True)
            check("IPSet member blocked", tcp(socket.AF_INET, "127.0.0.1", 18443, "127.0.0.2"), False)
        except (OSError, subprocess.SubprocessError) as exc:
            results.append({"test": "IPSet", "status": "ERROR", "reason": str(exc)[:240]})
    else:
        results.append({"test": "IPSet", "status": "SKIP", "reason": "missing tool"})
    print(json.dumps({"scope": "synthetic-loopback-network-namespace",
                      "live_policy": False, "results": results}, indent=2))
    if any(r["status"] in ("FAIL", "ERROR") for r in results):
        return 1
    return 2 if any(r["status"] == "SKIP" for r in results) else 0

def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--internal-worker":
        try:
            return run_fixture(int(sys.argv[2]))
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
            print(json.dumps({"status": "ERROR", "reason": str(exc)[:240]}))
            return 1
    if len(sys.argv) != 1:
        print("Usage: python3 test_security_namespace.py", file=sys.stderr)
        return 2
    if not shutil.which("unshare") or not shutil.which("ip"):
        print(json.dumps({"status": "SKIP", "reason": "unshare or ip missing"}))
        return 2
    try:
        # No root escalation is attempted. A caller with namespace permissions
        # can explicitly launch the fixture. The child has only loopback.
        p = subprocess.run(["unshare", "--net", "--fork", "--", sys.executable,
                            os.path.realpath(__file__), "--internal-worker", str(namespace())],
                           timeout=90, capture_output=True, text=True)
    except (OSError, subprocess.SubprocessError) as exc:
        print(json.dumps({"status": "ERROR", "reason": str(exc)[:240]}))
        return 1
    if p.stdout:
        print(p.stdout, end="")
    else:
        print(json.dumps({"status": "ERROR", "reason": p.stderr.strip()[:500]}))
    return p.returncode

if __name__ == "__main__":
    sys.exit(main())
