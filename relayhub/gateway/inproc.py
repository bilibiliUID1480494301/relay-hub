"""进程内直调：把"出口站转发给自己"的那层 loopback HTTP 换成直接调用。

背景（实测）：站间直通原先在出口站再发一次 HTTP 给自己（127.0.0.1），
于是每请求有两层 HTTP、两条线程。同跳数对照下：

    出口站公开接口 1135 RPS  vs  直通（loopback HTTP）270 RPS

差距全在这层多余的 socket 往返上。本模块把它换成同进程内的函数调用。

设计取舍：

* **不改既有处理逻辑**。仍复用 `RelayHandler._post()`，只是给它一份假的
  `rfile/wfile/headers`，因此鉴权、额度、限流、协议翻译全部照旧生效——
  省掉的只有 socket，不是规则。
* **保留流式**。响应通过队列逐块回传，边收边发；chunked 分帧在这里剥离，
  由调用方按自己的连接重新分帧。
* **失败可回退**。任何异常都由调用方退回 loopback HTTP，行为不劣化。
"""

from __future__ import annotations

import io
import queue
import threading
from dataclasses import dataclass, field
from email.message import Message
from typing import Any, Iterator


class InprocError(RuntimeError):
    """内部直调失败（调用方应回退到 loopback HTTP）。"""


@dataclass
class InprocResponse:
    status: int
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: Iterator[bytes] = iter(())

    def header(self, name: str, default: str = "") -> str:
        low = name.lower()
        for key, value in self.headers:
            if key.lower() == low:
                return value
        return default


class _ChunkDeframer:
    """把 chunked 流拆成裸数据块。只做分帧，不解释内容。"""

    def __init__(self, sink) -> None:
        self._buf = bytearray()
        self._sink = sink
        self._done = False

    def feed(self, data: bytes) -> None:
        if self._done:
            return
        self._buf += data
        while True:
            idx = self._buf.find(b"\r\n")
            if idx < 0:
                return
            try:
                size = int(bytes(self._buf[:idx]).split(b";")[0].strip(), 16)
            except ValueError as exc:
                raise InprocError(f"chunk 头非法: {exc}") from exc
            start = idx + 2
            if len(self._buf) < start + size + 2:
                return
            if size == 0:
                self._done = True
                return
            chunk = bytes(self._buf[start:start + size])
            del self._buf[:start + size + 2]
            self._sink(chunk)


class _PipeWriter:
    """充到 handler 的 wfile：先解析响应头，之后把正文塞进队列。"""

    def __init__(self, out: "queue.Queue[Any]") -> None:
        self._out = out
        self._head = bytearray()
        self._head_done = False
        self._deframer: _ChunkDeframer | None = None

    def write(self, data: bytes) -> int:
        if not isinstance(data, (bytes, bytearray)):
            data = bytes(data)
        if not self._head_done:
            self._head += data
            idx = self._head.find(b"\r\n\r\n")
            if idx < 0:
                return len(data)
            head = bytes(self._head[:idx]).decode("iso-8859-1")
            rest = bytes(self._head[idx + 4:])
            lines = head.split("\r\n")
            try:
                status = int(lines[0].split()[1])
            except (IndexError, ValueError) as exc:
                raise InprocError(f"响应行非法: {lines[0]!r}") from exc
            headers = []
            for line in lines[1:]:
                if ":" in line:
                    key, _, value = line.partition(":")
                    headers.append((key.strip(), value.strip()))
            chunked = any(
                k.lower() == "transfer-encoding" and "chunked" in v.lower()
                for k, v in headers
            )
            self._head_done = True
            self._deframer = _ChunkDeframer(self._out.put) if chunked else None
            self._out.put(("head", status, headers))
            if rest:
                if self._deframer:
                    self._deframer.feed(rest)
                else:
                    self._out.put(("body", rest))
            return len(data)
        if self._deframer:
            self._deframer.feed(bytes(data))
        else:
            self._out.put(("body", bytes(data)))
        return len(data)

    def flush(self) -> None:
        return


def dispatch(server: Any, path: str, body: bytes, headers: dict[str, str],
             client_ip: str = "127.0.0.1") -> InprocResponse:
    """在进程内跑一次完整请求，返回状态/头/正文流。

    调用方负责：把 `body` 原样给出、按返回的 headers 回写客户端。
    """
    from .service import RelayHandler

    out: "queue.Queue[Any]" = queue.Queue(maxsize=64)
    message = Message()
    for key, value in headers.items():
        message[key] = value
    message["Content-Length"] = str(len(body))

    handler = RelayHandler.__new__(RelayHandler)
    handler.server = server
    handler.client_address = (client_ip, 0)
    handler.headers = message
    handler.rfile = io.BytesIO(body)
    handler.wfile = _PipeWriter(out)
    handler.path = path
    handler.command = "POST"
    handler.request_version = "HTTP/1.1"
    handler.requestline = f"POST {path} HTTP/1.1"
    handler.close_connection = True

    def run() -> None:
        try:
            handler._begin_request()          # noqa: SLF001 - 复用同一入口
            handler._post()                   # noqa: SLF001
        except Exception as exc:  # noqa: BLE001
            out.put(("error", exc))
        finally:
            out.put(("end", None))

    threading.Thread(target=run, daemon=True).start()

    first = out.get()
    if first[0] == "error":
        raise InprocError(str(first[1]))
    if first[0] != "head":
        raise InprocError("没有拿到响应头")
    _, status, response_headers = first

    def stream() -> Iterator[bytes]:
        while True:
            item = out.get()
            if item[0] == "body":
                yield item[1]
            elif item[0] == "error":
                raise InprocError(str(item[1]))
            else:
                return

    return InprocResponse(status=status, headers=response_headers, body=stream())
