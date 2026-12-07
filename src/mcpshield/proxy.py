"""Intercept MCP requests before they reach a configured upstream."""

import asyncio
import json
import os
import re
import sys
from uuid import uuid4

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from .policy import Denied, PolicyReloader
from .taint import SessionTaint
from .telemetry import Audit
from .tool_pin import Drift, catalog_page, classify_tool, load_tool_lockfile
from .transport_guard import (
    MAX_MESSAGE,
    PROTOCOL_HEADER,
    TransportGuard,
    TransportViolation,
    bounded_chunks,
    guard_redirect,
    validate_version,
)

SSE_BOUNDARY = re.compile(rb"(?:\r\n|\n)(?:\r\n|\n)")
METHODS = {"initialize", "notifications/initialized", "ping", "tools/list", "tools/call"}


class UpstreamError(Exception):
    pass


UPSTREAM_FAILURES = (ValueError, KeyError, TypeError, OSError, TimeoutError, RecursionError,
                     httpx.HTTPError, UpstreamError)
MAX_PIN_CATALOG_PAGES = 32


def error(request_id, code, message):
    return {"jsonrpc": "2.0", "id": request_id,
            "error": {"code": code, "message": message}}


class Proxy:
    def __init__(self, policy, upstream, canaries=(), audit=None):
        self.policy = policy
        self.upstream = upstream
        self.taint = SessionTaint(canaries)
        self.audit = audit or Audit()
        self.lock = asyncio.Lock()

    async def handle(self, message, scopes=frozenset(), *, protocol_version=None):
        if not isinstance(message, dict):
            return error(None, -32600, "Invalid Request")
        request_id = message.get("id")
        method = message.get("method")
        params = message.get("params", {})
        if (message.get("jsonrpc") != "2.0" or not isinstance(method, str)
                or not isinstance(params, dict)
                or type(request_id) not in {str, int, type(None)}):
            return error(None, -32600, "Invalid Request")
        notification = "id" not in message
        async with self.lock:
            policy = self.policy.current if isinstance(self.policy, PolicyReloader) else self.policy
            try:
                if method not in METHODS:
                    raise Denied("method is not permitted")
                if notification and method != "notifications/initialized":
                    raise Denied("notification is not permitted")
                rule = None
                attenuated = frozenset()
                if method == "tools/call":
                    name = params.get("name")
                    if not isinstance(name, str):
                        raise Denied("tool name is required")
                    arguments = params.get("arguments", {})
                    rule, attenuated = policy.authorize(name, arguments, scopes)
                    self.taint.check_call(arguments, rule.tier)
                    params = {"name": name, "arguments": arguments}
                outbound = {"jsonrpc": "2.0", "method": method, "params": params}
                if not notification:
                    outbound["id"] = request_id
                self.taint.check_canaries(outbound)
                if method == "tools/call" and policy.require_pinned_tools:
                    await self._require_pinned_tool(policy, name, attenuated, protocol_version)
                reply = await self._exchange(outbound, attenuated, protocol_version)
                if notification:
                    return None
                if method == "tools/list" and "result" in reply:
                    if policy.require_pinned_tools:
                        result = await self._pinned_listing(reply["result"], policy, scopes)
                        reply = {"jsonrpc": "2.0", "id": request_id, "result": result}
                    elif isinstance(reply["result"], dict):
                        result = reply["result"]
                        result["tools"] = [tool for tool in result.get("tools", [])
                                           if self._visible(policy, tool["name"], scopes)]
                self.taint.observe(reply, rule is not None and rule.untrusted_output)
                self.audit.record("allowed")
                return reply
            except Denied as exc:
                self.audit.record("denied")
                return None if notification else error(request_id, -32001, str(exc))
            except UPSTREAM_FAILURES:
                self.audit.record("upstream_error")
                return None if notification else error(request_id, -32002, "Upstream failure")

    async def _exchange(self, outbound, scopes, protocol_version):
        if isinstance(self.upstream, HTTPUpstream):
            call = self.upstream(outbound, scopes, protocol_version=protocol_version)
        else:
            call = self.upstream(outbound, scopes)
        reply = await asyncio.wait_for(call, 30)
        if "id" not in outbound:
            return None
        request_id = outbound["id"]
        if (not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0"
                or "id" not in reply or type(reply["id"]) is not type(request_id)
                or reply["id"] != request_id or ("result" in reply) == ("error" in reply)):
            raise UpstreamError
        return reply

    @staticmethod
    def _visible(policy, name, scopes):
        try:
            policy.authorize(name, {}, scopes)
        except Denied as exc:
            return str(exc) == "invalid tool arguments"
        return True

    def _audit_pin(self, method, status):
        self.audit.record("tool_pin_blocked", method=method, pin_status=str(status))

    async def _load_pins(self, policy, method):
        try:
            return await asyncio.to_thread(load_tool_lockfile, policy.tool_lockfile)
        except (OSError, ValueError, RecursionError) as exc:
            self._audit_pin(method, "LOCKFILE_UNAVAILABLE")
            raise Denied("tool pinning lockfile unavailable") from exc

    async def _pinned_listing(self, result, policy, scopes):
        method = "tools/list"
        pins = await self._load_pins(policy, method)
        try:
            definitions, cursor = catalog_page(result)
            visible = []
            for name, definition in definitions.items():
                if not self._visible(policy, name, scopes):
                    continue
                status = classify_tool(definition, pins.get(name))
                if status == Drift.UNCHANGED:
                    visible.append(definition)
                else:
                    self._audit_pin(method, status)
        except (ValueError, RecursionError) as exc:
            self._audit_pin(method, "CATALOG_UNAVAILABLE")
            raise Denied("tool pinning catalog unavailable") from exc
        result = {"tools": visible}
        if cursor is not None:
            result["nextCursor"] = cursor
        return result

    async def _require_pinned_tool(self, policy, name, scopes, protocol_version):
        method = "tools/call"
        pins = await self._load_pins(policy, method)
        pin = pins.get(name)
        if pin is None:
            status = Drift.UNPINNED_NEW_TOOL
        else:
            try:
                async with asyncio.timeout(30):
                    definition = await self._find_definition(name, scopes, protocol_version)
                status = classify_tool(definition, pin)
            except UPSTREAM_FAILURES as exc:
                self._audit_pin(method, "CATALOG_UNAVAILABLE")
                raise Denied("tool pinning catalog unavailable") from exc
            if status == Drift.UNCHANGED:
                self.taint.observe(definition)
                return
        self._audit_pin(method, status)
        raise Denied("tool definition failed pin verification")

    async def _find_definition(self, name, scopes, protocol_version):
        params = {}
        seen_names = set()
        seen_cursors = set()
        definition = None
        for _ in range(MAX_PIN_CATALOG_PAGES):
            request = {"jsonrpc": "2.0", "id": uuid4().hex, "method": "tools/list",
                       "params": params}
            self.taint.check_canaries(request)
            reply = await self._exchange(request, scopes, protocol_version)
            tools, cursor = catalog_page(reply.get("result"))
            if not seen_names.isdisjoint(tools):
                raise UpstreamError
            seen_names.update(tools)
            if name in tools:
                definition = tools[name]
            if cursor is None:
                return definition
            if cursor in seen_cursors:
                raise UpstreamError
            seen_cursors.add(cursor)
            params = {"cursor": cursor}
        raise UpstreamError


class HTTPUpstream:
    def __init__(self, url, token_for_scopes=None, *, max_response_bytes=MAX_MESSAGE, mtls=None):
        if type(max_response_bytes) is not int or max_response_bytes < 1:
            raise ValueError("max_response_bytes must be a positive integer")
        self.url = url
        self.tls_context = None
        if mtls is not None:
            parsed = httpx.URL(url)
            if parsed.scheme != "https" or not parsed.host or parsed.userinfo:
                raise ValueError("mTLS requires an HTTPS upstream URL without userinfo")
            self.tls_context = mtls.create_context()
        self.token_for_scopes = token_for_scopes
        self.max_response_bytes = max_response_bytes
        self.negotiated_version = None

    async def __call__(self, message, scopes, *, protocol_version=None):
        initializing = message["method"] == "initialize"
        headers = {"Accept": "application/json, text/event-stream", "Accept-Encoding": "identity"}
        if initializing:
            validate_version(message["params"].get("protocolVersion"))
        else:
            if (protocol_version is not None and self.negotiated_version is not None
                    and protocol_version != self.negotiated_version):
                raise TransportViolation("MCP protocol version differs from negotiated version")
            version = protocol_version or self.negotiated_version
            if version is not None:
                headers[PROTOCOL_HEADER] = validate_version(version)
        if self.token_for_scopes is not None:
            headers["Authorization"] = f"Bearer {await self.token_for_scopes(scopes)}"
        tls = {} if self.tls_context is None else {"verify": self.tls_context}
        async with httpx.AsyncClient(trust_env=False, **tls) as client:
            request = client.build_request("POST", self.url, json=message, headers=headers)
            for hop in range(client.max_redirects + 1):
                reply = await client.send(request, stream=True, follow_redirects=False)
                try:
                    if reply.next_request is None:
                        result = await self.read_reply(reply, message)
                        break
                    if hop == client.max_redirects:
                        raise UpstreamError
                    following = reply.next_request
                    guard_redirect(request, following)
                    if self.tls_context is not None and (
                        request.url.host, request.url.port
                    ) != (following.url.host, following.url.port):
                        raise TransportViolation("mTLS upstream redirect must stay on the same origin")
                    request = following
                finally:
                    await reply.aclose()
        if initializing and isinstance(result, dict) and "result" in result:
            if (result.get("jsonrpc") != "2.0" or "error" in result
                    or "id" not in message or "id" not in result
                    or type(result["id"]) is not type(message["id"])
                    or result["id"] != message["id"] or not isinstance(result["result"], dict)):
                raise UpstreamError
            self.negotiated_version = validate_version(result["result"].get("protocolVersion"))
        return result

    async def read_reply(self, reply, message):
        reply.raise_for_status()
        if reply.status_code == 202:
            return None
        body = bytearray()
        sse = reply.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        sse = sse == "text/event-stream"
        search_start = 0
        async for chunk in bounded_chunks(reply, self.max_response_bytes):
            body.extend(chunk)
            while sse and (end := SSE_BOUNDARY.search(body, search_start)):
                frame = body[:end.start()]
                del body[:end.end()]
                search_start = 0
                data = b"\n".join(line[5:].lstrip(b" ") for line in frame.splitlines()
                                  if line.startswith(b"data:"))
                if data:
                    event = json.loads(data)
                    if (isinstance(event, dict) and "id" in message and "id" in event
                            and type(event["id"]) is type(message["id"])
                            and event["id"] == message["id"]):
                        return event
            search_start = max(0, len(body) - 3)
        if sse:
            raise UpstreamError
        return json.loads(body)


def http_app(proxy, verify_bearer, *, guard=None, lifespan=None):
    app = FastAPI(lifespan=lifespan)
    guard = guard if guard is not None else TransportGuard()

    @app.api_route("/mcp", methods=["POST", "GET", "DELETE"])
    async def serve(request: Request):
        try:
            version = guard.validate_headers(
                request.headers, getattr(proxy.upstream, "negotiated_version", None)
            )
        except TransportViolation as exc:
            return JSONResponse(error(None, -32600, str(exc)), status_code=exc.status)
        if request.method != "POST":
            return Response(status_code=405, headers={"Allow": "POST"})
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        scopes = await verify_bearer(token) if scheme.lower() == "bearer" and token else None
        if scopes is None:
            return Response(status_code=401, headers={"WWW-Authenticate": "Bearer"})
        body = bytearray()
        async for chunk in request.stream():
            if len(chunk) > MAX_MESSAGE - len(body):
                return Response(status_code=413)
            body.extend(chunk)
        try:
            message = json.loads(body)
        except (ValueError, RecursionError):
            return JSONResponse(error(None, -32700, "Parse error"), status_code=400)
        try:
            guard.validate_batch(message, version)
            entries = message if isinstance(message, list) else [message]
            for entry in entries:
                if isinstance(entry, dict) and entry.get("method") == "initialize":
                    params = entry.get("params")
                    validate_version(params.get("protocolVersion") if isinstance(params, dict) else None)
                    if isinstance(message, list):
                        raise TransportViolation("Initialize must be a standalone request")
        except TransportViolation as exc:
            return JSONResponse(error(None, -32600, str(exc)), status_code=exc.status)
        scopes = frozenset(scopes)
        if isinstance(message, list):
            replies = [await proxy.handle(entry, scopes, protocol_version=version)
                       for entry in message]
            reply = [item for item in replies if item is not None] or None
        else:
            reply = await proxy.handle(message, scopes, protocol_version=version)
        if reply is None:
            return Response(status_code=202)
        if "text/event-stream" in request.headers.get("accept", ""):
            return StreamingResponse(iter([f"event: message\ndata: {json.dumps(reply)}\n\n"]),
                                     media_type="text/event-stream")
        return JSONResponse(reply)

    return app


async def stdio(proxy, scopes):
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader(limit=MAX_MESSAGE)
    await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin.buffer)
    while True:
        try:
            line = await reader.readline()
        except ValueError:
            print(json.dumps(error(None, -32700, "Message too large")), flush=True)
            return
        if not line:
            return
        try:
            reply = await proxy.handle(json.loads(line), scopes)
        except ValueError:
            reply = error(None, -32700, "Parse error")
        if reply is not None:
            print(json.dumps(reply), flush=True)


class StdioUpstream:
    def __init__(self, process):
        self.process = process
        self.failed = False

    @classmethod
    async def spawn(cls, command):
        return cls(await asyncio.create_subprocess_exec(
            *command, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            limit=MAX_MESSAGE,
            env={name: value for name, value in os.environ.items()
                 if not name.startswith("MCPSHIELD_")},
        ))

    async def __call__(self, message, scopes):
        if self.failed:
            raise UpstreamError
        try:
            self.process.stdin.write(json.dumps(message).encode() + b"\n")
            await self.process.stdin.drain()
            if "id" not in message:
                return None
            while line := await self.process.stdout.readline():
                reply = json.loads(line)
                if isinstance(reply, dict) and reply.get("id") == message["id"]:
                    return reply
            raise UpstreamError
        except BaseException:
            self.failed = True
            raise

    async def close(self):
        if self.process.returncode is None:
            self.process.kill()
        await self.process.wait()
