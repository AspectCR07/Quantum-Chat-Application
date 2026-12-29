"""Command line entry point.

    python app.py                 demo: relay, Alice, Bob and Eve on this computer
    python app.py relay           run a relay for other computers
    python app.py chat --relay ws://HOST:8765/ws
"""
from __future__ import annotations

import argparse
import asyncio
import sys
import webbrowser

from aiohttp import web

try:
    import cryptography.hazmat.primitives.asymmetric.mlkem  # noqa: F401
except ImportError:
    sys.exit("ML-KEM is missing. Run: pip install -r requirements.txt")

from qchat.crypto import Invite
from qchat.node import Node
from qchat.relay import Relay

LOCAL = "127.0.0.1"


async def serve(app: web.Application, host: str, port: int) -> tuple[web.AppRunner, int]:
    runner = web.AppRunner(app, access_log=None, shutdown_timeout=1)
    await runner.setup()
    await web.TCPSite(runner, host, port).start()
    return runner, runner.addresses[0][1]


def on_loop_error(loop: asyncio.AbstractEventLoop, context: dict) -> None:
    # On Windows, asyncio reports a traceback whenever a browser tab closes abruptly.
    if not isinstance(context.get("exception"), ConnectionResetError):
        loop.default_exception_handler(context)


async def run(args: argparse.Namespace) -> None:
    asyncio.get_running_loop().set_exception_handler(on_loop_error)
    runners, urls = [], []
    try:
        if args.mode in ("demo", "relay"):
            relay = Relay()
            host = args.host if args.mode == "relay" else LOCAL
            runner, relay_port = await serve(relay.app(), host, args.port)
            runners.append(runner)
            if args.mode == "relay":
                print(f"Relay listening on {host}:{relay_port}")
                print(f"Others join with: python app.py chat --relay ws://THIS-COMPUTER:{relay_port}/ws")
            urls.append(("Eve", f"http://{LOCAL}:{relay_port}/#{relay.token}"))
        if args.mode == "demo":
            invite = Invite.new()
            for name in ("Bob", "Alice"):
                node = Node(f"ws://{LOCAL}:{relay_port}/ws", invite, name)
                runner, port = await serve(node.app(), LOCAL, 0)
                runners.append(runner)
                urls.append((name, f"http://{LOCAL}:{port}/#{node.token}"))
        if args.mode == "chat":
            node = Node(args.relay)
            runner, port = await serve(node.app(), LOCAL, args.port)
            runners.append(runner)
            urls.append(("Chat", f"http://{LOCAL}:{port}/#{node.token}"))

        for label, url in urls:
            print(f"{label + ':':<7}{url}")
            if not args.no_browser:
                webbrowser.open(url)
        print("Press Ctrl+C to stop.", flush=True)
        await asyncio.Event().wait()
    finally:
        for runner in runners:
            await runner.cleanup()


def main() -> None:
    parser = argparse.ArgumentParser(description="Quantum-safe chat with simulated BB84")
    parser.set_defaults(mode="demo", port=0)
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--no-browser", action="store_true", help="only print the links")
    parser.add_argument("--no-browser", action="store_true", help="only print the links")
    modes = parser.add_subparsers(dest="mode")
    modes.add_parser("demo", parents=[shared], help="everything on this computer (default)")
    relay = modes.add_parser("relay", parents=[shared], help="run a relay")
    relay.add_argument("--host", default="0.0.0.0")
    relay.add_argument("--port", type=int, default=8765)
    chat = modes.add_parser("chat", parents=[shared], help="run your own chat client")
    chat.add_argument("--relay", required=True, metavar="WS_URL")
    chat.add_argument("--port", type=int, default=0)
    args = parser.parse_args()
    args.mode = args.mode or "demo"
    if args.mode == "chat" and not args.relay.startswith(("ws://", "wss://")):
        parser.error("--relay must start with ws:// or wss://")
    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        pass
    except OSError as error:
        sys.exit(f"Could not start: {error}")


if __name__ == "__main__":
    main()
