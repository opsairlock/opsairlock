"""Zero-dependency outbound TCP reverse tunnel client (Pro Zero-Port Mode).

Bridges raw encrypted TLS/SSH bytes between the hosted OpsAirlock Router and
local 127.0.0.1:<local_port> so the client VPS requires ZERO inbound ports.
"""

from __future__ import annotations

import socket
import threading
from typing import Dict, Tuple


def _pipe_sockets(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            chunk = src.recv(4096)
            if not chunk:
                break
            dst.sendall(chunk)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def open_reverse_tunnel(
    router_host: str,
    router_port: int,
    token: str,
    local_host: str = "127.0.0.1",
    local_port: int = 8888,
    target_kind: str = "https",
    connect_timeout: float = 10.0,
    use_tls: bool = True,
) -> Tuple[int, threading.Thread]:
    """Perform TLS-protected TUNNEL_HELLO handshake and start background bidirectional byte relay.

    Returns (allocated_public_port, bridge_thread). Raises PermissionError on Free tier.
    """
    raw_ctrl = socket.create_connection((router_host, router_port), timeout=connect_timeout)
    if use_tls:
        from .approval import build_tls_context
        ctrl = build_tls_context().wrap_socket(raw_ctrl, server_hostname=router_host)
    else:
        ctrl = raw_ctrl
    ctrl.settimeout(None)
    hello = f"TUNNEL_HELLO {token} {target_kind}\n".encode("utf-8")
    ctrl.sendall(hello)

    resp_buf = b""
    while b"\n" not in resp_buf and len(resp_buf) < 256:
        part = ctrl.recv(256)
        if not part:
            break
        resp_buf += part
    line = resp_buf.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()

    if line.startswith("ERR "):
        ctrl.close()
        raise PermissionError(line)
    if not line.startswith("OK "):
        ctrl.close()
        raise RuntimeError(f"Unexpected tunnel handshake response: {line!r}")

    public_port = int(line.split()[1])

    def _bridge() -> None:
        try:
            local = socket.create_connection((local_host, local_port), timeout=connect_timeout)
            local.settimeout(None)
        except OSError:
            ctrl.close()
            return
        t1 = threading.Thread(target=_pipe_sockets, args=(ctrl, local), daemon=True)
        t2 = threading.Thread(target=_pipe_sockets, args=(local, ctrl), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        ctrl.close()
        local.close()

    bridge_thread = threading.Thread(target=_bridge, daemon=True)
    bridge_thread.start()
    return public_port, bridge_thread
