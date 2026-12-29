"""One person's client: holds their keys and serves their interface on localhost."""
from __future__ import annotations

import asyncio
import base64
import json
import secrets
import time

import aiohttp
from aiohttp import WSMsgType, web

from . import circuits
from .crypto import Invite
from .relay import MAX_FRAME, authenticate, page, same_origin
from .session import (
    BLOCK_SIZES,
    DEFAULT_BLOCK,
    MAX_TEXT,
    Report,
    Session,
    SessionFailed,
    clean_name,
)

HISTORY = 500
CIRCUIT_QUBITS = 8


class Node:
    def __init__(self, relay_url: str, invite: Invite | None = None, name: str = ""):
        self.token = secrets.token_urlsafe(24)
        self.relay_url = relay_url
        self.block = DEFAULT_BLOCK
        self._client = secrets.token_hex(16)  # lets the relay replace our stale connections
        self._invite = invite
        self._name = clean_name(name) if name else ""
        self._phase, self._detail = "idle", ""
        self._session: Session | None = None
        self._outbox: asyncio.Queue | None = None
        self._link: asyncio.Task | None = None
        self._jobs: set[asyncio.Task] = set()
        self._items: dict[str, dict] = {}  # chat history, in memory only
        self._uis: set[web.WebSocketResponse] = set()

    # ---- local web interface -----------------------------------------------

    def app(self) -> web.Application:
        app = web.Application(middlewares=[self._local_only])
        app.add_routes(
            [
                web.get("/", page("chat.html", "text/html")),
                web.get("/chat.js", page("chat.js", "text/javascript")),
                web.get("/style.css", page("style.css", "text/css")),
                web.get("/ui", self._ui_socket),
            ]
        )
        app.on_startup.append(self._on_startup)
        app.on_shutdown.append(self._on_shutdown)
        return app

    @staticmethod
    @web.middleware
    async def _local_only(request: web.Request, handler) -> web.StreamResponse:
        # Refusing other Host values stops DNS rebinding from a website.
        if request.host.rsplit(":", 1)[0] not in ("127.0.0.1", "localhost"):
            raise web.HTTPForbidden()
        return await handler(request)

    async def _on_startup(self, _app: web.Application) -> None:
        if self._invite and self._name:
            self._connect()

    async def _on_shutdown(self, _app: web.Application) -> None:
        self._disconnect()
        for ws in list(self._uis):
            await ws.close()

    async def _ui_socket(self, request: web.Request) -> web.StreamResponse:
        if not same_origin(request):
            raise web.HTTPForbidden()
        ws = web.WebSocketResponse(max_msg_size=256 * 1024, heartbeat=20)
        await ws.prepare(request)
        if not await authenticate(ws, self.token):
            return ws
        await ws.send_json({"t": "state", **self._state()})
        await ws.send_json({"t": "history", "items": list(self._items.values())})
        self._uis.add(ws)
        try:
            async for raw in ws:
                if raw.type is not WSMsgType.TEXT:
                    break
                try:
                    await self._command(ws, json.loads(raw.data))
                except (ValueError, KeyError, TypeError) as error:
                    text = str(error) if type(error) is ValueError else "Invalid request."
                    await ws.send_json({"t": "error", "text": text})
        finally:
            self._uis.discard(ws)
        return ws

    async def _command(self, ws: web.WebSocketResponse, msg: dict) -> None:
        cmd = msg["cmd"]
        if cmd in ("create", "join"):
            invite = Invite.new() if cmd == "create" else Invite.parse(str(msg["invite"]))
            self._disconnect()
            self._items.clear()
            self._broadcast({"t": "history", "items": []})
            self._name, self._invite = clean_name(msg["name"]), invite
            self._connect()
        elif cmd == "reconnect" and self._invite:
            self._disconnect()
            self._connect()
        elif cmd == "leave":
            self._disconnect()
            self._invite = None
            self._items.clear()
            self._broadcast({"t": "history", "items": []})
            self._set_phase("idle")
        elif cmd == "block":
            if msg["n"] not in BLOCK_SIZES:
                raise ValueError("Unsupported block size.")
            self.block = msg["n"]
            if self._session:
                self._session.block = self.block
            self._push_state()
        elif cmd == "send":
            text = str(msg["text"]).strip()
            if not text or len(text) > MAX_TEXT:
                raise ValueError(f"Messages can be 1 to {MAX_TEXT} characters long.")
            self._submit(self._new_item(True, text))
        elif cmd == "retry":
            item = self._items[str(msg["id"])]
            if item["mine"] and item["status"] == "blocked":
                self._submit(item)
        elif cmd == "circuit":
            await self._circuit(ws, self._items[str(msg["id"])])

    async def _circuit(self, ws: web.WebSocketResponse, item: dict) -> None:
        sample = (item["report"] or {}).get("sample", {})
        if not (circuits.AVAILABLE and item["mine"] and "peer_bases" in sample):
            raise ValueError("No circuit is available for this exchange.")
        rows = [sample[k][:CIRCUIT_QUBITS] for k in ("bits", "bases", "peer_bases")]
        image = await asyncio.to_thread(circuits.circuit_png, *rows)
        await ws.send_json({"t": "circuit", "id": item["id"], "image": image})

    def _state(self) -> dict:
        ready = self._phase == "ready" and self._session is not None
        return {
            "phase": self._phase,
            "detail": self._detail,
            "name": self._name,
            "invite": self._invite.text if self._invite else "",
            "relay": self.relay_url,
            "block": self.block,
            "blocks": list(BLOCK_SIZES),
            "peer": self._session.peer_name if ready else "",
            "safety": self._session.safety if ready else "",
            "circuits": circuits.AVAILABLE,
        }

    def _broadcast(self, msg: dict) -> None:
        for ws in list(self._uis):
            self._spawn(self._safe_send(ws, json.dumps(msg)))

    @staticmethod
    async def _safe_send(ws: web.WebSocketResponse, data: str) -> None:
        try:
            await ws.send_str(data)
        except (ConnectionError, RuntimeError):
            pass

    def _spawn(self, coro) -> None:
        task = asyncio.create_task(coro)
        self._jobs.add(task)
        task.add_done_callback(self._jobs.discard)

    def _push_state(self) -> None:
        self._broadcast({"t": "state", **self._state()})

    def _set_phase(self, phase: str, detail: str = "") -> None:
        self._phase, self._detail = phase, detail
        self._push_state()

    # ---- messages ------------------------------------------------------------

    def _new_item(self, mine: bool, text: str) -> dict:
        item = {
            "id": secrets.token_hex(8),
            "mine": mine,
            "text": text,
            "status": "exchanging",
            "report": None,
            "at": time.time(),
        }
        self._items[item["id"]] = item
        while len(self._items) > HISTORY:
            del self._items[next(iter(self._items))]
        return item

    def _update(self, item: dict, status: str, report: Report | None = None) -> None:
        item["status"] = status
        if report is not None:
            item["report"] = report.public()
        self._broadcast({"t": "item", "item": item})

    def _submit(self, item: dict) -> None:
        session = self._session
        if self._phase != "ready" or session is None:
            self._update(item, "blocked")
            return
        item["report"] = None
        self._update(item, "exchanging")
        self._spawn(self._send(session, item))

    async def _send(self, session: Session, item: dict) -> None:
        reached = {"sent": False}

        def progress(report: Report) -> None:
            reached["sent"] = reached["sent"] or report.stage == "sent"
            self._update(item, "exchanging", report)

        try:
            report = await session.send_text(item["text"], progress)
        except SessionFailed:
            self._update(item, "unconfirmed" if reached["sent"] else "blocked")
        else:
            self._update(item, "blocked" if report.abort else "delivered", report)

    def _on_session(self, session: Session, event: str, data: dict) -> None:
        if session is not self._session:
            return
        if event == "established":
            self._set_phase("ready")
        elif event == "failed":
            self._set_phase("failed", data["reason"])
        elif event in ("incoming", "text"):
            report: Report = data["report"]
            item_id = f"in-{session.tag}-{report.xid}"
            item = self._items.get(item_id)
            if item is None:
                item = self._new_item(False, "")
                del self._items[item["id"]]
                item["id"] = item_id
                self._items[item_id] = item
            if event == "text":
                item["text"] = data["text"]
                self._update(item, "delivered", report)
            else:
                self._update(item, "blocked" if report.abort else "exchanging", report)

    # ---- link to the relay ---------------------------------------------------

    def _connect(self) -> None:
        self._set_phase("connecting")
        self._link = asyncio.create_task(self._run_link(self._invite))

    def _disconnect(self) -> None:
        if self._link:
            self._link.cancel()
            self._link = None
        self._end_session()

    def _end_session(self) -> None:
        session, self._session = self._session, None
        if session:
            session.close()

    async def _run_link(self, invite: Invite) -> None:
        delay = 1.0
        while True:
            try:
                async with aiohttp.ClientSession() as http:
                    async with http.ws_connect(
                        self.relay_url, max_msg_size=MAX_FRAME, heartbeat=15
                    ) as ws:
                        delay = 1.0
                        await ws.send_json({"t": "join", "room": invite.room, "client": self._client})
                        if not await self._pump(ws, invite):
                            return
            except (aiohttp.ClientError, OSError, asyncio.TimeoutError):
                pass
            self._end_session()
            self._set_phase("connecting", "The relay cannot be reached. Trying again.")
            await asyncio.sleep(delay)
            delay = min(delay * 2, 15.0)

    async def _pump(self, ws: aiohttp.ClientWebSocketResponse, invite: Invite) -> bool:
        """Read until the socket closes. Returns False if reconnecting is pointless."""
        # Writes go through a queue so a slow write can never stop us reading,
        # which is what would let two busy peers deadlock through the relay.
        outbox: asyncio.Queue = asyncio.Queue()
        writer = asyncio.create_task(self._write(ws, outbox))
        try:
            async for raw in ws:
                if raw.type is not WSMsgType.TEXT:
                    break
                try:
                    msg = json.loads(raw.data)
                    kind = msg["t"]
                    if kind == "waiting":
                        self._set_phase("waiting")
                    elif kind == "full":
                        self._set_phase("failed", "Two people are already using this invite.")
                        return False
                    elif kind == "peer":
                        self._open_session(invite, outbox, msg["epoch"])
                    elif kind == "peer_left":
                        self._end_session()
                        self._set_phase("waiting", "The other person left.")
                    elif kind == "frame" and self._session:
                        self._session.on_frame(base64.b64decode(msg["d"], validate=True))
                    elif kind in ("photons", "outcomes") and self._session:
                        self._session.on_quantum(msg)
                except (ValueError, KeyError, TypeError):
                    break  # the relay is not speaking the protocol
            return True
        finally:
            writer.cancel()

    @staticmethod
    async def _write(ws: aiohttp.ClientWebSocketResponse, outbox: asyncio.Queue) -> None:
        try:
            while True:
                await ws.send_json(await outbox.get())
        except (ConnectionError, RuntimeError, aiohttp.ClientError):
            pass  # the reader notices the closed socket

    def _open_session(self, invite: Invite, outbox: asyncio.Queue, epoch: int) -> None:
        self._end_session()
        session = Session(
            invite.psk,
            self._name,
            lambda f: outbox.put_nowait(
                {"t": "frame", "epoch": epoch, "d": base64.b64encode(f).decode()}
            ),
            lambda q: outbox.put_nowait({"epoch": epoch, **q}),
            lambda event, data: self._on_session(session, event, data),
            self.block,
        )
        self._session = session
        self._set_phase("handshake")
        session.start()
