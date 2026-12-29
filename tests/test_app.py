"""The real relay and nodes over real sockets, driven the way the browser drives them."""
import asyncio
import contextlib
import json

import aiohttp
import pytest
from aiohttp import web

from qchat.crypto import Invite
from qchat.node import Node
from qchat.relay import Relay


class Ui:
    def __init__(self, http, node, port):
        self.http, self.node, self.port = http, node, port
        self.state, self.items, self.other = {}, {}, []

    async def open(self):
        origin = f"http://127.0.0.1:{self.port}"
        self.ws = await self.http.ws_connect(
            f"ws://127.0.0.1:{self.port}/ui", headers={"Origin": origin}, max_msg_size=0
        )
        await self.ws.send_json({"token": self.node.token})
        self.reader = asyncio.create_task(self.read())
        return self

    async def read(self):
        async for raw in self.ws:
            msg = json.loads(raw.data)
            if msg["t"] == "state":
                self.state = msg
            elif msg["t"] == "history":
                self.items = {i["id"]: i for i in msg["items"]}
            elif msg["t"] == "item":
                self.items[msg["item"]["id"]] = msg["item"]
            else:
                self.other.append(msg)

    async def cmd(self, cmd, **fields):
        await self.ws.send_json({"cmd": cmd, **fields})

    async def until(self, check):
        async with asyncio.timeout(30):
            while not check(self):
                await asyncio.sleep(0.01)

    async def phase(self, name):
        await self.until(lambda u: u.state.get("phase") == name)

    def rows(self):
        return [(i["mine"], i["text"], i["status"]) for i in self.items.values()]


@contextlib.asynccontextmanager
async def world(count=2):
    runners = []

    async def serve(app, port=0):
        runner = web.AppRunner(app, shutdown_timeout=0.2)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", port).start()
        runners.append(runner)
        return runner.addresses[0][1]

    relay = Relay()
    relay_port = await serve(relay.app())
    async with aiohttp.ClientSession() as http:
        uis = []
        for _ in range(count):
            node = Node(f"ws://127.0.0.1:{relay_port}/ws")
            uis.append(await Ui(http, node, await serve(node.app())).open())
        try:
            yield relay, relay_port, http, uis
        finally:
            for ui in uis:
                await ui.ws.close()
            for runner in reversed(runners):
                await runner.cleanup()


async def pair(a, b):
    await a.phase("idle")
    await a.cmd("create", name="Alice")
    await a.phase("waiting")
    await b.cmd("join", name="Bob", invite=a.state["invite"])
    await a.phase("ready")
    await b.phase("ready")


def run(coro):
    asyncio.run(asyncio.wait_for(coro, 90))


def test_full_conversation_with_attack_and_retry():
    async def go():
        async with world() as (relay, _, _, (a, b)):
            await pair(a, b)
            assert a.state["peer"] == "Bob" and a.state["safety"] == b.state["safety"]
            await a.cmd("send", text="hello")
            await b.until(lambda u: (False, "hello", "delivered") in u.rows())
            await a.until(lambda u: (True, "hello", "delivered") in u.rows())

            relay.intercept = 1.0
            await b.cmd("send", text="psst")
            await b.until(lambda u: (True, "psst", "blocked") in u.rows())
            await a.until(lambda u: (False, "", "blocked") in u.rows())

            relay.intercept = 0.0
            blocked = next(i for i in b.items.values() if i["status"] == "blocked")
            await b.cmd("retry", id=blocked["id"])
            await a.until(lambda u: (False, "psst", "delivered") in u.rows())
            await b.until(lambda u: (True, "psst", "delivered") in u.rows())

    run(go())


def test_reconnect_leave_and_rejoin():
    async def go():
        async with world() as (relay, _, _, (a, b)):
            await pair(a, b)
            first = a.state["safety"]
            for ui in (a, b, a):
                await ui.cmd("reconnect")
                await ui.until(lambda u: u.state["safety"] not in ("", first))
                await a.until(lambda u: u.state["safety"] and u.state["safety"] == b.state["safety"])
                first = a.state["safety"]
            invite = a.state["invite"]
            await b.cmd("leave")
            await a.phase("waiting")
            await b.cmd("join", name="Bobby", invite=invite)
            await a.until(lambda u: u.state["peer"] == "Bobby")
            await a.cmd("send", text="back")
            await b.until(lambda u: (False, "back", "delivered") in u.rows())
            await a.cmd("leave")
            await b.cmd("leave")
            await a.phase("idle")
            for _ in range(200):
                if not relay.rooms:
                    break
                await asyncio.sleep(0.01)
            assert not relay.rooms

    run(go())


def test_third_person_is_refused():
    async def go():
        async with world(3) as (_, _, _, (a, b, c)):
            await pair(a, b)
            await c.cmd("join", name="Mallory", invite=a.state["invite"])
            await c.phase("failed")
            await a.cmd("send", text="still here")
            await b.until(lambda u: (False, "still here", "delivered") in u.rows())

    run(go())


def test_bad_commands_are_reported_not_fatal():
    async def go():
        async with world(1) as (_, _, _, (a,)):
            await a.cmd("join", name="x", invite="nonsense")
            await a.cmd("block", n=7)
            await a.cmd("retry", id="missing")
            await a.cmd("send", text="   ")
            await a.ws.send_str("[]")
            await a.until(lambda u: len(u.other) == 5)
            await a.cmd("create", name="x")
            await a.phase("waiting")

    run(go())


def test_interfaces_reject_strangers():
    async def go():
        async with world(1) as (relay, relay_port, http, (a,)):
            targets = [(a.port, "/ui"), (relay_port, "/console")]
            for port, path in targets:
                url = f"http://127.0.0.1:{port}{path}"
                for headers in ({}, {"Origin": "http://evil.example"}):
                    with pytest.raises(aiohttp.WSServerHandshakeError):
                        await http.ws_connect(url, headers=headers)
                good = {"Origin": f"http://127.0.0.1:{port}"}
                for first in ('{"token": "guess"}', "{}", "[]", "junk", '{"token": "é"}'):
                    ws = await http.ws_connect(url, headers=good)
                    await ws.send_str(first)
                    await ws.receive()
                    assert ws.close_code == 4401
            rebound = await http.get(f"http://127.0.0.1:{a.port}/", headers={"Host": "evil.example"})
            assert rebound.status == 403
            home = await http.get(f"http://127.0.0.1:{a.port}/")
            assert "script-src 'self'" in home.headers["Content-Security-Policy"]

    run(go())


def test_relay_survives_garbage():
    async def go():
        async with world() as (relay, port, http, (a, b)):
            join = {"t": "join", "room": "0" * 32, "client": "x"}
            for messages in (
                ["junk"],
                ["[]"],
                ['{"t":"join"}'],
                ['{"t":"join","room":5,"client":"x"}'],
                [json.dumps(join), "junk"],
                [json.dumps(join), "[]"],
                [json.dumps(join), '{"t":"frame"}'],
            ):
                ws = await http.ws_connect(f"ws://127.0.0.1:{port}/ws")
                for m in messages:
                    await ws.send_str(m)
                async with asyncio.timeout(5):
                    while (await ws.receive()).type is aiohttp.WSMsgType.TEXT:
                        pass
            await pair(a, b)
            await a.cmd("send", text="fine")
            await b.until(lambda u: (False, "fine", "delivered") in u.rows())

    run(go())


def test_relay_restart():
    async def go():
        invite = Invite.new()
        relay = Relay()
        runner = web.AppRunner(relay.app(), shutdown_timeout=0.2)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", 0).start()
        port = runner.addresses[0][1]
        nodes = [Node(f"ws://127.0.0.1:{port}/ws", invite, n) for n in ("Al", "Bo")]
        for n in nodes:
            n._connect()

        async def ready():
            async with asyncio.timeout(20):
                while not all(n._phase == "ready" for n in nodes):
                    await asyncio.sleep(0.02)

        await ready()
        await runner.cleanup()
        async with asyncio.timeout(20):
            while any(n._phase == "ready" for n in nodes):
                await asyncio.sleep(0.02)
        runner = web.AppRunner(Relay().app(), shutdown_timeout=0.2)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", port).start()
        await ready()
        for n in nodes:
            n._disconnect()
        await asyncio.sleep(0.1)
        await runner.cleanup()

    run(go())


def test_circuit_image():
    pytest.importorskip("qiskit")

    async def go():
        async with world() as (_, _, _, (a, b)):
            await pair(a, b)
            await a.cmd("send", text="x")
            await a.until(lambda u: (True, "x", "delivered") in u.rows())
            await a.cmd("circuit", id=next(iter(a.items)))
            await a.until(lambda u: any(m["t"] == "circuit" for m in u.other))
            assert a.other[-1]["image"].startswith("data:image/png;base64,")

    run(go())
