"""Zero-dependency Python 3 stdlib RFC 6455 WebSocket framing & handshake helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import socket
import struct
import threading
from typing import Dict, Optional, Tuple

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_WS_FRAME_BYTES = 16 * 1024 * 1024


def compute_ws_accept(sec_websocket_key: str) -> str:
    raw = (sec_websocket_key.strip() + WS_GUID).encode("ascii")
    return base64.b64encode(hashlib.sha1(raw).digest()).decode("ascii")


def _recv_exact(sock: socket.socket, n: int) -> Optional[bytes]:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def read_ws_frame(sock: socket.socket) -> Optional[Tuple[int, bytes, bool]]:
    """Read one RFC 6455 WebSocket frame. Returns (opcode, payload, fin) or None on EOF."""
    hdr = _recv_exact(sock, 2)
    if not hdr:
        return None
    b1, b2 = hdr[0], hdr[1]
    fin = bool(b1 & 0x80)
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F

    if length == 126:
        ext = _recv_exact(sock, 2)
        if not ext:
            return None
        length = struct.unpack("!H", ext)[0]
    elif length == 127:
        ext = _recv_exact(sock, 8)
        if not ext:
            return None
        length = struct.unpack("!Q", ext)[0]

    if length > MAX_WS_FRAME_BYTES:
        raise ValueError(f"WebSocket frame exceeds limit ({length} > {MAX_WS_FRAME_BYTES})")
    mask_key = _recv_exact(sock, 4) if masked else None
    if masked and not mask_key:
        return None

    payload = _recv_exact(sock, length) if length > 0 else b""
    if payload is None:
        return None

    if mask_key:
        payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return opcode, payload, fin


def write_ws_frame(
    sock: socket.socket,
    opcode: int,
    payload: bytes,
    mask: bool = False,
    fin: bool = True,
) -> None:
    """Write one RFC 6455 WebSocket frame (mask=True for client->server, False for server->client)."""
    b1 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    length = len(payload)
    mask_bit = 0x80 if mask else 0x00

    header = bytearray([b1])
    if length < 126:
        header.append(mask_bit | length)
    elif length < 65536:
        header.append(mask_bit | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(mask_bit | 127)
        header.extend(struct.pack("!Q", length))

    if mask:
        mask_key = os.urandom(4)
        header.extend(mask_key)
        masked_payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        sock.sendall(bytes(header) + masked_payload)
    else:
        sock.sendall(bytes(header) + payload)


def relay_ws_pair(
    sock_a: socket.socket,
    sock_b: socket.socket,
    mask_to_a: bool = False,
    mask_to_b: bool = False,
    idle_timeout: float = 1800.0,
) -> None:
    """Bidirectionally forward RFC 6455 frames between two upgraded WebSocket sockets."""
    for _s in (sock_a, sock_b):
        try:
            _s.settimeout(idle_timeout)
        except OSError:
            pass

    def _pump(src: socket.socket, dst: socket.socket, mask_dst: bool) -> None:
        try:
            while True:
                frame = read_ws_frame(src)
                if frame is None:
                    break
                opcode, payload, fin = frame
                write_ws_frame(dst, opcode, payload, mask=mask_dst, fin=fin)
                if opcode == 0x8:  # CLOSE
                    break
        except (OSError, ValueError):
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    t1 = threading.Thread(target=_pump, args=(sock_a, sock_b, mask_to_b), daemon=True)
    t2 = threading.Thread(target=_pump, args=(sock_b, sock_a, mask_to_a), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()


def client_ws_handshake(
    sock: socket.socket,
    host_header: str,
    path: str,
    extra_headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, str]]:
    """Perform RFC 6455 client Upgrade handshake over an already-connected socket."""
    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
    lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host_header}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {ws_key}",
        "Sec-WebSocket-Version: 13",
    ]
    if any(ch in path for ch in ("\r", "\n")) or any(ch in host_header for ch in ("\r", "\n")):
        raise ValueError("CRLF injection blocked in WebSocket handshake.")
    if extra_headers:
        for k, v in extra_headers.items():
            ks, vs = str(k), str(v)
            if any(ch in ks or ch in vs for ch in ("\r", "\n")):
                continue
            if ks.lower() not in ("host", "upgrade", "connection", "sec-websocket-key", "sec-websocket-version", "content-length"):
                lines.append(f"{ks}: {vs}")
    req_bytes = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8")
    sock.sendall(req_bytes)

    raw = bytearray()
    while not raw.endswith(b"\r\n\r\n") and len(raw) < 16384:
        chunk = sock.recv(1)
        if not chunk:
            break
        raw.extend(chunk)
    head_part = bytes(raw).split(b"\r\n\r\n", 1)[0].decode("utf-8", errors="replace")
    resp_lines = head_part.split("\r\n")
    status_code = int(resp_lines[0].split()[1]) if resp_lines and len(resp_lines[0].split()) >= 2 else 500
    headers: Dict[str, str] = {}
    for ln in resp_lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip()] = v.strip()
    if status_code == 101:
        got_accept = ""
        for hk, hv in headers.items():
            if hk.lower() == "sec-websocket-accept":
                got_accept = hv.strip()
                break
        expected_accept = compute_ws_accept(ws_key)
        if not got_accept or not hmac.compare_digest(got_accept, expected_accept):
            raise ValueError("Invalid Sec-WebSocket-Accept in WebSocket handshake.")
    return status_code, headers
