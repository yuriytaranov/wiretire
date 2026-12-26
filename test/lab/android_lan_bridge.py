#!/usr/bin/env python3
"""
Lightweight user-space bridge between a host LAN interface (<LAN_IP>) and the isolated Linux
netns inside wiretire-lab VM for physical Android device -> Linux WireTire E2E acceptance testing.

Modes:
  vm-netns: runs inside wt-relay-a bridging Unix sockets -> entry_ip:7443 / UDP 20000..20009.
  vm-root:  runs inside wiretire-lab (root) bridging 127.0.0.1:17443/17445 <-> Unix sockets.
  host:     runs on the host binding <LAN_IP>:7443 (TCP), <LAN_IP>:20000..20009 (UDP),
            and <LAN_IP>:18090 (direct LAN HTTP echo observer for T23 non-VPN apps).
"""
import argparse
import json
import socket
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer


def pipe_tcp(src, dst):
    try:
        while True:
            data = src.recv(32768)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass


def start_tcp_forwarder(listen_host, listen_port, target_host, target_port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((listen_host, listen_port))
    srv.listen(64)
    print(f"[tcp] {listen_host}:{listen_port} -> {target_host}:{target_port}", flush=True)

    def loop():
        while True:
            c, _ = srv.accept()
            try:
                u = socket.create_connection((target_host, target_port), timeout=5)
            except OSError as e:
                print(f"[tcp] dial {target_host}:{target_port} failed: {e}", flush=True)
                c.close()
                continue
            threading.Thread(target=pipe_tcp, args=(c, u), daemon=True).start()
            threading.Thread(target=pipe_tcp, args=(u, c), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def run_vm_netns_server(entry_ip, ctrl_sock_path, udp_sock_path, target_ctrl_port):
    import os
    for p in (ctrl_sock_path, udp_sock_path):
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass

    # 1. Control TCP forwarder over Unix socket -> entry_ip:7443
    ctrl_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ctrl_srv.bind(ctrl_sock_path)
    os.chmod(ctrl_sock_path, 0o666)
    ctrl_srv.listen(64)

    def ctrl_loop():
        while True:
            c, _ = ctrl_srv.accept()
            try:
                u = socket.create_connection((entry_ip, target_ctrl_port), timeout=5)
            except OSError as e:
                print(f"[vm-netns] dial {entry_ip}:{target_ctrl_port} failed: {e}", flush=True)
                c.close()
                continue
            threading.Thread(target=pipe_tcp, args=(c, u), daemon=True).start()
            threading.Thread(target=pipe_tcp, args=(u, c), daemon=True).start()

    threading.Thread(target=ctrl_loop, daemon=True).start()

    # 2. Framed UDP mux over Unix socket:
    # Frame format: uint16 dst_port, uint16 client_port, uint32 client_ip, uint32 payload_len, payload
    udp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    udp_srv.bind(udp_sock_path)
    os.chmod(udp_sock_path, 0o666)
    udp_srv.listen(8)
    print(f"[vm-netns] ready: ctrl={ctrl_sock_path} udp={udp_sock_path} -> {entry_ip}", flush=True)

    while True:
        mux_conn, _ = udp_srv.accept()
        print("[vm-netns] UDP mux client connected", flush=True)
        send_lock = threading.Lock()
        # Map (client_ip, client_port, dst_port) -> local UDP socket inside wt-relay-a
        sessions = {}
        sess_lock = threading.Lock()

        def udp_reply_reader(usock, c_ip, c_port, d_port, mconn):
            try:
                while True:
                    data, _ = usock.recvfrom(65535)
                    hdr = struct.pack("!HHIH", d_port, c_port, c_ip, len(data))
                    with send_lock:
                        mconn.sendall(hdr + data)
            except OSError:
                pass

        try:
            while True:
                hdr = recv_exact(mux_conn, 10)
                if not hdr:
                    break
                d_port, c_port, c_ip, plen = struct.unpack("!HHIH", hdr)
                payload = recv_exact(mux_conn, plen)
                if payload is None:
                    break
                key = (c_ip, c_port, d_port)
                with sess_lock:
                    usock = sessions.get(key)
                    if usock is None:
                        usock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        usock.bind(("0.0.0.0", 0))
                        sessions[key] = usock
                        threading.Thread(
                            target=udp_reply_reader,
                            args=(usock, c_ip, c_port, d_port, mux_conn),
                            daemon=True,
                        ).start()
                usock.sendto(payload, (entry_ip, d_port))
        except OSError:
            pass
        finally:
            mux_conn.close()
            with sess_lock:
                for u in sessions.values():
                    try:
                        u.close()
                    except OSError:
                        pass
                sessions.clear()


def run_vm_root_relay(ctrl_sock_path, udp_sock_path, ctrl_tcp_port, udp_tcp_port):
    def forward_tcp_to_unix(tcp_port, unix_path, label):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", tcp_port))
        srv.listen(64)
        print(f"[vm-root:{label}] 127.0.0.1:{tcp_port} -> {unix_path}", flush=True)

        def loop():
            while True:
                c, _ = srv.accept()
                try:
                    u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    u.connect(unix_path)
                except OSError as e:
                    print(f"[vm-root:{label}] connect {unix_path} failed: {e}", flush=True)
                    c.close()
                    continue
                threading.Thread(target=pipe_tcp, args=(c, u), daemon=True).start()
                threading.Thread(target=pipe_tcp, args=(u, c), daemon=True).start()

        threading.Thread(target=loop, daemon=True).start()

    forward_tcp_to_unix(ctrl_tcp_port, ctrl_sock_path, "ctrl")
    forward_tcp_to_unix(udp_tcp_port, udp_sock_path, "udp-mux")
    while True:
        time.sleep(3600)


def run_host_side(lan_ip, ctrl_port, udp_start, udp_end, vm_ctrl_port, vm_udp_port, echo_port, echo_log):
    # 1. TCP control plane forwarder: lan_ip:7443 -> 127.0.0.1:vm_ctrl_port
    start_tcp_forwarder(lan_ip, ctrl_port, "127.0.0.1", vm_ctrl_port)

    # 2. UDP AWG entry relay forwarder: lan_ip:20000..20009 <-> framed TCP 127.0.0.1:vm_udp_port
    udp_sockets = {}
    for p in range(udp_start, udp_end + 1):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((lan_ip, p))
        udp_sockets[p] = s
    print(f"[host] UDP {lan_ip}:{udp_start}..{udp_end} bound", flush=True)

    mux_lock = threading.Lock()
    mux_state = {"sock": None}

    def ensure_mux():
        with mux_lock:
            if mux_state["sock"] is not None:
                return mux_state["sock"]
            s = socket.create_connection(("127.0.0.1", vm_udp_port), timeout=5)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            mux_state["sock"] = s
            threading.Thread(target=mux_reader, args=(s,), daemon=True).start()
            print(f"[host] connected UDP mux to 127.0.0.1:{vm_udp_port}", flush=True)
            return s

    def mux_reader(msock):
        try:
            while True:
                hdr = recv_exact(msock, 10)
                if not hdr:
                    break
                d_port, c_port, c_ip, plen = struct.unpack("!HHIH", hdr)
                payload = recv_exact(msock, plen)
                if payload is None:
                    break
                ip_str = socket.inet_ntoa(struct.pack("!I", c_ip))
                us = udp_sockets.get(d_port)
                if us is not None:
                    us.sendto(payload, (ip_str, c_port))
        except OSError:
            pass
        finally:
            with mux_lock:
                if mux_state["sock"] is msock:
                    mux_state["sock"] = None
            try:
                msock.close()
            except OSError:
                pass

    def udp_listener_loop(d_port, usock):
        while True:
            try:
                data, (c_ip_str, c_port) = usock.recvfrom(65535)
                c_ip = struct.unpack("!I", socket.inet_aton(c_ip_str))[0]
                hdr = struct.pack("!HHIH", d_port, c_port, c_ip, len(data))
                msock = ensure_mux()
                with mux_lock:
                    msock.sendall(hdr + data)
            except OSError as e:
                print(f"[host] udp {d_port} send err: {e}", flush=True)
                time.sleep(0.2)

    for p, s in udp_sockets.items():
        threading.Thread(target=udp_listener_loop, args=(p, s), daemon=True).start()

    # 3. Direct LAN HTTP echo server (proves non-VPN apps on the Android device exit via direct Wi-Fi!)
    class EchoHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            rec = {
                "service": "direct-lan-echo",
                "remote_ip": self.client_address[0],
                "remote_port": self.client_address[1],
                "host": self.headers.get("Host", ""),
                "path": self.path,
                "ts": time.time(),
            }
            body = (json.dumps(rec) + "\n").encode()
            if echo_log:
                with open(echo_log, "a") as f:
                    f.write(json.dumps(rec) + "\n")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    httpd = HTTPServer((lan_ip, echo_port), EchoHandler)
    print(f"[host] direct LAN HTTP echo on http://{lan_ip}:{echo_port}/echo", flush=True)
    httpd.serve_forever()


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="mode", required=True)

    p1 = sub.add_parser("vm-netns")
    p1.add_argument("--entry-ip", required=True)
    p1.add_argument("--ctrl-sock", required=True)
    p1.add_argument("--udp-sock", required=True)
    p1.add_argument("--ctrl-port", type=int, default=7443)

    p2 = sub.add_parser("vm-root")
    p2.add_argument("--ctrl-sock", required=True)
    p2.add_argument("--udp-sock", required=True)
    p2.add_argument("--ctrl-tcp-port", type=int, default=17443)
    p2.add_argument("--udp-tcp-port", type=int, default=17445)

    p3 = sub.add_parser("host")
    p3.add_argument("--lan-ip", required=True)
    p3.add_argument("--ctrl-port", type=int, default=7443)
    p3.add_argument("--udp-start", type=int, default=20000)
    p3.add_argument("--udp-end", type=int, default=20009)
    p3.add_argument("--vm-ctrl-port", type=int, default=17443)
    p3.add_argument("--vm-udp-port", type=int, default=17445)
    p3.add_argument("--echo-port", type=int, default=18090)
    p3.add_argument("--echo-log", default="")

    args = p.parse_args()
    if args.mode == "vm-netns":
        run_vm_netns_server(args.entry_ip, args.ctrl_sock, args.udp_sock, args.ctrl_port)
    elif args.mode == "vm-root":
        run_vm_root_relay(args.ctrl_sock, args.udp_sock, args.ctrl_tcp_port, args.udp_tcp_port)
    elif args.mode == "host":
        run_host_side(args.lan_ip, args.ctrl_port, args.udp_start, args.udp_end,
                      args.vm_ctrl_port, args.vm_udp_port, args.echo_port, args.echo_log)


if __name__ == "__main__":
    main()
