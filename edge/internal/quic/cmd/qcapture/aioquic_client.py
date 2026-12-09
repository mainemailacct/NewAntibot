"""Sends one HTTP/3 GET with aioquic to a qcapture endpoint (library profile capture).

    python aioquic_client.py 127.0.0.1 PORT [server-name]

Needs `pip install aioquic` (use a virtualenv). Certificate verification is off: loopback test endpoint only.
"""
import asyncio
import sys

from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration


class Client(QuicConnectionProtocol):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.http = H3Connection(self._quic)
        self.done = asyncio.Event()

    def quic_event_received(self, event):
        for e in self.http.handle_event(event):
            if isinstance(e, DataReceived) and e.stream_ended:
                self.done.set()
            elif isinstance(e, HeadersReceived) and e.stream_ended:
                self.done.set()


async def main(host: str, port: int, name: str) -> None:
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, verify_mode=0)
    cfg.server_name = name
    async with connect(host, port, configuration=cfg, create_protocol=Client) as c:
        sid = c._quic.get_next_available_stream_id()
        c.http.send_headers(sid, [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", f"{name}:{port}".encode()),
                                  (b":path", b"/"), (b"user-agent", b"aioquic")], end_stream=True)
        c.transmit()
        await asyncio.wait_for(c.done.wait(), 10)


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], int(sys.argv[2]), sys.argv[3] if len(sys.argv) > 3 else "localhost"))
