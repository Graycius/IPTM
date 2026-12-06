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
        except (OSError, subprocess.SubprocessError) as exc:
            results.append({"test": suffix, "status": "ERROR", "reason": str(exc)[:240]})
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
