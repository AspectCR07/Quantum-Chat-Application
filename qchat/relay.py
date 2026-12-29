"""Untrusted relay, simulated quantum channel and Eve's console.

The relay pairs two peers by room id and forwards opaque frames. It also plays
the part of the optical fibre: a simulator has to know the qubit states, so
BB84 cannot protect anyone from the relay itself. The session's ML-KEM, X25519
and invite secrets do that. See docs/SECURITY.md.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import hmac
import json
import math
import re
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
from aiohttp import WSMsgType, web

from . import bb84
from .session import BLOCK_SIZES, pack, unpack

STATIC = Path(__file__).parent / "static"
MAX_FRAME = 4 * 1024 * 1024
MAX_PEERS = 200
MAX_PENDING_BATCHES = 4
SEND_TIMEOUT = 10.0
JOIN_TIMEOUT = 10.0
ROOM_ID = re.compile(r"[0-9a-f]{32}")
XID = re.compile(r"[AB][0-9]{1,9}")
FRAME_KINDS = {1: "hello", 2: "key encapsulation", 3: "confirmation", 4: "sealed"}

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def page(name: str, content_type: str):
    async def handler(_request: web.Request) -> web.Response:
        body = (STATIC / name).read_bytes()
        return web.Response(
            body=body, content_type=content_type, charset="utf-8", headers=SECURITY_HEADERS
        )

    return handler


def same_origin(request: web.Request) -> bool:
    """Browsers always send Origin on WebSocket upgrades; other sites must not get in."""
    origin = request.headers.get("Origin", "")
    return origin.split("://", 1)[-1] == request.host


async def authenticate(ws: web.WebSocketResponse, token: str) -> bool:
    """The first message must carry the token from the page's URL fragment."""
    try:
        msg = await ws.receive(timeout=JOIN_TIMEOUT)
        given = json.loads(msg.data)["token"] if msg.type is WSMsgType.TEXT else ""
        ok = hmac.compare_digest(str(given).encode(), token.encode())
    except (asyncio.TimeoutError, ValueError, KeyError, TypeError):
        ok = False
    if not ok:
        await ws.close(code=4401, message=b"bad token")
    return ok


@dataclass(eq=False)
class Peer:
    ws: web.WebSocketResponse
    client: str = ""
    batches: dict[str, bb84.PhotonBatch] = field(default_factory=dict)  # waiting to be measured


@dataclass
class Room:
    label: str
    peers: list[Peer] = field(default_factory=list)
    epoch: int = 0


class Relay:
    def __init__(self) -> None:
        self.token = secrets.token_urlsafe(24)
        self.rooms: dict[str, Room] = {}
        self.intercept = 0.0
        self.noise = 0.0
        self.seen = {"frames": 0, "bytes": 0, "qubits": 0, "measured": 0}
        self._consoles: set[asyncio.Queue] = set()
        self._peers = 0

    def app(self) -> web.Application:
        app = web.Application()
        app.add_routes(
            [
                web.get("/", page("eve.html", "text/html")),
                web.get("/eve.js", page("eve.js", "text/javascript")),
                web.get("/style.css", page("style.css", "text/css")),
                web.get("/ws", self._peer_socket),
                web.get("/console", self._console_socket),
            ]
        )
        return app

    # ---- peers -------------------------------------------------------------

    async def _peer_socket(self, request: web.Request) -> web.StreamResponse:
        if self._peers >= MAX_PEERS:
            raise web.HTTPServiceUnavailable(text="relay is full")
        ws = web.WebSocketResponse(max_msg_size=MAX_FRAME, heartbeat=15)
        await ws.prepare(request)
        self._peers += 1
        peer, room, room_id = Peer(ws), None, ""
        try:
            hello = await ws.receive(timeout=JOIN_TIMEOUT)
            msg = json.loads(hello.data) if hello.type is WSMsgType.TEXT else {}
            room_id = msg["room"]
            if msg.get("t") != "join" or not ROOM_ID.fullmatch(room_id):
                raise ValueError("bad join")
            peer.client = str(msg["client"])[:64]
            room = await self._join(room_id, peer)
            if room is None:
                return ws
            async for raw in ws:
                if raw.type is not WSMsgType.TEXT:
                    break
                await self._handle(room, peer, json.loads(raw.data))
        except (asyncio.TimeoutError, ValueError, KeyError, TypeError, binascii.Error):
            pass  # malformed traffic: drop the connection
        finally:
            self._peers -= 1
            if room is not None:
                await self._leave(room_id, room, peer)
            await ws.close()
        return ws

    async def _join(self, room_id: str, peer: Peer) -> Room | None:
        room = self.rooms.setdefault(room_id, Room(room_id[:6]))
        # A client that reconnects replaces its own stale connection.
        for old in [p for p in room.peers if p.client == peer.client]:
            await self._leave(room_id, room, old)
            await old.ws.close()
        self.rooms[room_id] = room
        if len(room.peers) >= 2:
            await self._send(peer, {"t": "full"})
            return None
        room.peers.append(peer)
        room.epoch += 1
        epoch = room.epoch
        if len(room.peers) == 2:
            for p in list(room.peers):
                p.batches.clear()
                if room.epoch == epoch:  # nobody left while we were sending
                    await self._send(p, {"t": "peer", "epoch": epoch})
        else:
            await self._send(peer, {"t": "waiting"})
        return room

    async def _leave(self, room_id: str, room: Room, peer: Peer) -> None:
        if peer not in room.peers:
            return
        room.peers.remove(peer)
        room.epoch += 1
        if room.peers:
            await self._send(room.peers[0], {"t": "peer_left"})
        elif self.rooms.get(room_id) is room:
            del self.rooms[room_id]

    @staticmethod
    async def _send(peer: Peer, msg: dict) -> None:
        try:
            await asyncio.wait_for(peer.ws.send_json(msg), SEND_TIMEOUT)
        except (ConnectionError, RuntimeError):
            pass  # its own handler cleans up
        except asyncio.TimeoutError:
            await peer.ws.close()

    async def _handle(self, room: Room, peer: Peer, msg: dict) -> None:
        # The epoch pins traffic to one pairing, so frames meant for a peer that
        # has just left never reach whoever joins next.
        if msg["epoch"] != room.epoch or len(room.peers) != 2:
            return
        other = room.peers[1] if room.peers[0] is peer else room.peers[0]
        kind = msg["t"]
        if kind == "frame":
            raw = base64.b64decode(msg["d"], validate=True)
            self.seen["frames"] += 1
            self.seen["bytes"] += len(raw)
            self._publish(
                {
                    "t": "frame",
                    "room": room.label,
                    "from": room.peers.index(peer),
                    "kind": FRAME_KINDS.get(raw[0] if raw else 0, "unknown"),
                    "size": len(raw),
                    "head": raw[:24].hex(),
                }
            )
            await self._send(other, {"t": "frame", "epoch": room.epoch, "d": msg["d"]})
            return

        xid = msg["xid"]
        if not XID.fullmatch(xid):
            raise ValueError("bad exchange id")
        if kind == "photons":
            n = (len(base64.b64decode(msg["bits"], validate=True))) * 8
            if n not in BLOCK_SIZES:
                raise ValueError("bad block size")
            batch, measured = bb84.transmit(
                unpack(msg["bits"], n), unpack(msg["bases"], n), self.intercept, self.noise
            )
            while len(other.batches) >= MAX_PENDING_BATCHES:
                del other.batches[next(iter(other.batches))]
            other.batches[xid] = batch
            self.seen["qubits"] += n
            self.seen["measured"] += measured
            self._publish(
                {
                    "t": "photons",
                    "room": room.label,
                    "from": room.peers.index(peer),
                    "n": n,
                    "measured": measured,
                }
            )
            await self._send(other, {"t": "photons", "epoch": room.epoch, "xid": xid})
        elif kind == "measure":
            batch = peer.batches.pop(xid, None)
            if batch is not None:
                bits = batch.measure(unpack(msg["bases"], batch.n))
                reply = {"t": "outcomes", "epoch": room.epoch, "xid": xid, "bits": pack(bits)}
                await self._send(peer, reply)
        else:
            raise ValueError("unknown message")

    # ---- Eve's console -------------------------------------------------------

    def _state(self) -> dict:
        return {
            "t": "state",
            "intercept": self.intercept,
            "noise": self.noise,
            "rooms": sum(len(r.peers) == 2 for r in self.rooms.values()),
            **self.seen,
        }

    def _publish(self, event: dict) -> None:
        event["at"] = time.time()
        for queue in self._consoles:
            if not queue.full():  # a slow console loses events, never slows the chat
                queue.put_nowait(event)

    async def _console_socket(self, request: web.Request) -> web.StreamResponse:
        if not same_origin(request):
            raise web.HTTPForbidden()
        ws = web.WebSocketResponse(max_msg_size=4096, heartbeat=15)
        await ws.prepare(request)
        if not await authenticate(ws, self.token):
            return ws
        queue: asyncio.Queue = asyncio.Queue(maxsize=500)
        self._consoles.add(queue)
        sender = asyncio.create_task(self._feed_console(ws, queue))
        try:
            async for raw in ws:
                if raw.type is not WSMsgType.TEXT:
                    break
                msg = json.loads(raw.data)
                intercept, noise = float(msg["intercept"]), float(msg["noise"])
                if math.isfinite(intercept) and math.isfinite(noise):
                    self.intercept = float(np.clip(intercept, 0, 1))
                    self.noise = float(np.clip(noise, 0, 0.5))
        except (ValueError, KeyError, TypeError):
            pass
        finally:
            sender.cancel()
            self._consoles.discard(queue)
            await ws.close()
        return ws

    async def _feed_console(self, ws: web.WebSocketResponse, queue: asyncio.Queue) -> None:
        """Send batched updates four times a second."""
        try:
            while True:
                events = [queue.get_nowait() for _ in range(queue.qsize())]
                await ws.send_json({"state": self._state(), "events": events[-60:]})
                await asyncio.sleep(0.25)
        except (ConnectionError, RuntimeError):
            pass
