"""最小 WebSocket 服务端（RFC 6455），只用标准库。

为什么自己写而不是依赖 `websockets`：

* 项目对外的承诺是"运行时零第三方依赖"，服务端推送（余额预警、额度耗尽）
  属于基础功能，不该因此多一个必装包；
* 需要的只是子集：握手、文本/二进制帧、ping/pong、close。
  不做分片重组、不做扩展协商（permessage-deflate 等）——这些用不到。

上游桥接（把 TTS 的 WS 流量转给 DeepSeek）需要 WS **客户端**，
那部分用可选依赖 `websockets`，没装时由调用方返回 501。
"""

from __future__ import annotations

import base64
import hashlib
import socket
import struct
from dataclasses import dataclass
from typing import Any, Iterator

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_FRAME = 1 << 20  # 单帧 1 MiB；上游音频帧远小于这个数

OP_CONT, OP_TEXT, OP_BINARY, OP_CLOSE, OP_PING, OP_PONG = 0x0, 0x1, 0x2, 0x8, 0x9, 0xA


class WsError(RuntimeError):
    """握手或帧不合法。"""


def accept_key(client_key: str) -> str:
    digest = hashlib.sha1((client_key.strip() + GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


@dataclass
class Opened:
    sock: socket.socket
    head: bytes     # 握手时顺带读到的多余字节（极少见，但不能丢）


def handshake(sock: socket.socket, headers: dict[str, str], path: str) -> None:
    """完成 101 握手。headers 需已按小写键传入。"""
    if headers.get("upgrade", "").lower() != "websocket":
        raise WsError("不是 WebSocket 升级请求")
    key = headers.get("sec-websocket-key")
    if not key:
        raise WsError("缺少 Sec-WebSocket-Key")
    response = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept_key(key)}\r\n\r\n"
    )
    sock.sendall(response.encode("ascii"))


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < n:
        piece = sock.recv(n - len(chunks))
        if not piece:
            raise WsError("连接已关闭")
        chunks += piece
    return bytes(chunks)


def read_frame(sock: socket.socket) -> tuple[int, bytes]:
    """读一帧，返回 (opcode, payload)。只支持单帧（不做分片拼接）。"""
    head = _recv_exact(sock, 2)
    opcode = head[0] & 0x0F
    masked = bool(head[1] & 0x80)
    length = head[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", _recv_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", _recv_exact(sock, 8))[0]
    if length > MAX_FRAME:
        raise WsError(f"帧过大：{length}")
    mask = _recv_exact(sock, 4) if masked else b""
    payload = _recv_exact(sock, length) if length else b""
    if masked and payload:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return opcode, payload


def encode_frame(opcode: int, payload: bytes) -> bytes:
    """服务端发出的帧不加掩码。"""
    head = bytearray([0x80 | opcode])
    length = len(payload)
    if length < 126:
        head.append(length)
    elif length < (1 << 16):
        head.append(126)
        head += struct.pack("!H", length)
    else:
        head.append(127)
        head += struct.pack("!Q", length)
    return bytes(head) + payload


def send_text(sock: socket.socket, text: str) -> None:
    sock.sendall(encode_frame(OP_TEXT, text.encode("utf-8")))


def send_binary(sock: socket.socket, data: bytes) -> None:
    sock.sendall(encode_frame(OP_BINARY, data))


def close(sock: socket.socket, code: int = 1000, reason: str = "") -> None:
    payload = struct.pack("!H", code) + reason.encode("utf-8")[:120]
    try:
        sock.sendall(encode_frame(OP_CLOSE, payload))
    except OSError:
        pass


def iter_messages(sock: socket.socket) -> Iterator[tuple[int, bytes]]:
    """逐帧产出，自动回 pong；收到 close 结束。"""
    while True:
        opcode, payload = read_frame(sock)
        if opcode == OP_CLOSE:
            return
        if opcode == OP_PING:
            try:
                sock.sendall(encode_frame(OP_PONG, payload))
            except OSError:
                return
            continue
        if opcode in (OP_TEXT, OP_BINARY):
            yield opcode, payload


def parse_headers(raw: bytes) -> dict[str, str]:
    """把请求头行解析成小写键的字典。"""
    headers: dict[str, str] = {}
    for line in raw.decode("iso-8859-1").split("\r\n")[1:]:
        if ":" in line:
            key, _, value = line.partition(":")
            headers[key.strip().lower()] = value.strip()
    return headers


def to_json_safe(payload: Any) -> Any:
    return payload


class Conn:
    """把帧编解码绑到一对读写回调上。

    服务端（BaseHTTPRequestHandler）用 `self.rfile.read / self.wfile.write`，
    客户端用 socket 的 recv/sendall——同一套帧逻辑，不用为两种传输写两遍。
    """

    def __init__(self, read, write) -> None:
        self._read = read
        self._write = write

    def _exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            piece = self._read(n - len(buf))
            if not piece:
                raise WsError("连接已关闭")
            buf += piece
        return bytes(buf)

    def read_frame(self) -> tuple[int, bytes]:
        head = self._exact(2)
        opcode = head[0] & 0x0F
        masked = bool(head[1] & 0x80)
        length = head[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._exact(8))[0]
        if length > MAX_FRAME:
            raise WsError(f"帧过大：{length}")
        mask = self._exact(4) if masked else b""
        payload = self._exact(length) if length else b""
        if masked and payload:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return opcode, payload

    def send(self, opcode: int, payload: bytes) -> None:
        self._write(encode_frame(opcode, payload))

    def send_text(self, text: str) -> None:
        self.send(OP_TEXT, text.encode("utf-8"))

    def send_binary(self, data: bytes) -> None:
        self.send(OP_BINARY, data)

    def close(self, code: int = 1000, reason: str = "") -> None:
        try:
            self.send(OP_CLOSE, struct.pack("!H", code) + reason.encode("utf-8")[:120])
        except OSError:
            pass

    def messages(self) -> Iterator[tuple[int, bytes]]:
        while True:
            opcode, payload = self.read_frame()
            if opcode == OP_CLOSE:
                return
            if opcode == OP_PING:
                try:
                    self.send(OP_PONG, payload)
                except OSError:
                    return
                continue
            if opcode in (OP_TEXT, OP_BINARY):
                yield opcode, payload
