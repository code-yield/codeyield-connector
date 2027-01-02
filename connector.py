"""Single-account, interactive ChatGPT plan client for POSIX desktops."""
import base64
import fcntl
import getpass
import re
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import time
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request

import jwt

ISSUER = "https://auth.openai.com"
API = "https://api.openai.com/v1"
TOKEN = ISSUER + "/api/accounts/oauth/token"
PLAN = "chatgpt.tokens.use.direct"
DYNAMIC = "dynamic_agent_client"
USAGE = "https://chatgpt.com/settings/usage"
ROOT = Path.home() / ".codeyield-connector"
FILE = ROOT / "session.json"


class Stop(Exception):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def request(url, data=None, token=None):
    req = Request(url)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    if isinstance(data, dict):
        req.add_header("Content-Type", "application/json")
        data = json.dumps(data).encode()
    return build_opener(NoRedirect).open(req, data, timeout=90)


def read(url, data=None, token=None):
    with request(url, data, token) as response:
        return json.load(response)


def save(record):
    with tempfile.NamedTemporaryFile(dir=ROOT, mode="w", delete=False) as f:
        json.dump(record, f)
    os.replace(f.name, FILE)


def callback(query, state, previous):
    params = parse_qs(query, keep_blank_values=True)
    if any(len(v) != 1 for v in params.values()) or params.get("state") != [state]:
        raise Stop("Invalid authorization callback.")
    client = params.get("client_id", [previous])[0]
    if "error" in params or not params.get("code", [""])[0]:
        raise Stop("Authorization declined or incomplete.")
    if not client or client == DYNAMIC or (previous and client != previous):
        raise Stop("Invalid client registration.")
    return client, params["code"][0]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/auth/callback" or self.headers.get("Host") != self.server.authority:
            self.send_error(404)
            return
        self.server.query = url.query
        self.send_response(200)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(b"Return to CodeYield Connector to check sign-in.")


def exchange(**fields):
    return read(TOKEN, urlencode(dict(resource=API, **fields)).encode())


def verified_subject(encoded, client, nonce):
    keys = jwt.PyJWKClient(ISSUER + "/.well-known/jwks.json")
    key = keys.get_signing_key_from_jwt(encoded)
    claims = jwt.decode(encoded, key.key, algorithms=["RS256"], issuer=ISSUER,
                        audience=client, options={"require": ["exp", "sub", "nonce", "iat"]})
    if claims["nonce"] != nonce or claims.get("azp", client) != client:
        raise Stop("Identity check failed.")
    return claims["sub"]


def login(record):
    state, nonce, verifier = (secrets.token_urlsafe(48) for _ in range(3))
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    previous = record.get("client_id")
    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.authority = "127.0.0.1:" + str(server.server_port)
        uri = "http://" + server.authority + "/auth/callback"
        args = dict(client_id=previous or DYNAMIC, ext_agent_host_id=record["host"],
                    redirect_uri=uri, response_type="code", state=state, nonce=nonce,
                    resource=API, code_challenge_method="S256", code_challenge=challenge,
                    scope="openid profile email offline_access resource.invoke " + PLAN)
        if not previous:
            args["agent_name_hint"] = "CodeYield Connector"
        server.query = None
        server.timeout = 1
        deadline = time.monotonic() + 180
        if not webbrowser.open(ISSUER + "/api/accounts/authorize?" + urlencode(args)):
            raise Stop("Open a desktop browser and try again.")
        while server.query is None and time.monotonic() < deadline:
            server.handle_request()
        if server.query is None:
            raise Stop("Sign-in timed out.")
        client, code = callback(server.query, state, previous)
    tokens = exchange(grant_type="authorization_code", client_id=client, code=code,
                      code_verifier=verifier, redirect_uri=uri)
    sub = verified_subject(tokens["id_token"], client, nonce)
    if record.get("sub", sub) != sub:
        raise Stop("Different account. Sign in with the original account.")
    update(dict(host=record["host"], client_id=client, sub=sub), tokens)


def update(record, tokens):
    scope = tokens.get("scope", record.get("scope", ""))
    record.update(scope=scope, expires=time.time() + int(tokens["expires_in"]),
                  access_token=tokens["access_token"])
    for field in ("refresh_token", "id_token"):
        if field in tokens:
            record[field] = tokens[field]
    save(record)
    check_scope(record)


def check_scope(record):
    if PLAN not in record.get("scope", "").split():
        raise Stop("ChatGPT plan permission missing. Run login to authorize.")


def access(record):
    check_scope(record)
    if record["expires"] < time.time() + 60:
        if not record.get("refresh_token"):
            raise Stop("Run login again.")
        update(record, exchange(grant_type="refresh_token", client_id=record["client_id"],
                                refresh_token=record["refresh_token"]))
    return record["access_token"]


def logout(record):
    if record.get("refresh_token"):
        endpoint = read(ISSUER + "/.well-known/openid-configuration")["revocation_endpoint"]
        if not endpoint.startswith(ISSUER + "/"):
            raise Stop("Unexpected revocation endpoint.")
        body = urlencode(dict(client_id=record["client_id"], token=record["refresh_token"],
                               token_type_hint="refresh_token")).encode()
        with request(endpoint, body) as response:
            if response.status != 200:
                raise Stop("Revocation failed.")
    save({k: record[k] for k in ("host", "client_id", "sub") if k in record})


def stream(lines):
    for line in lines:
        if not line.startswith(b"data:"):
            continue
        data = line[5:].strip()
        if data == b"[DONE]":
            break
        event = json.loads(data)
        kind = event["type"]
        if kind == "response.output_text.delta":
            print("".join(c for c in event["delta"] if c.isprintable() or c in "\n\t"),
                  end="", flush=True)
        elif kind == "response.completed":
            usage = event["response"].get("usage") or {}
            print()
            print("ChatGPT plan | input", usage.get("input_tokens", "?"),
                  "| output", usage.get("output_tokens", "?"), file=sys.stderr)
            return usage
        elif kind in ("error", "response.failed", "response.incomplete"):
            break
    raise Stop("Incomplete response. Check usage at " + USAGE)


REPORTS = "https://api.codeyieldai.com/v1/connect/events"


def destination(key):
    if not re.fullmatch(r"cy-connect-[A-Za-z0-9_-]{43}", key):
        raise Stop("Use a CodeYield subscription reporting key.")
    try:
        info = read(REPORTS, {"action": "check"}, key)
        if info["scopes"] != ["connect-byos"]:
            raise ValueError
        return {k: str(uuid.UUID(info[k])) if info[k] is not None else None
                for k in ("workspace", "project", "key_id")}
    except Exception:
        raise Stop("Cannot verify subscription key. Check workspace access and reporting settings.") from None


def pair(record):
    check_scope(record)
    if not sys.stdin.isatty():
        raise Stop("Pair from an interactive terminal.")
    key = getpass.getpass("CodeYield reporting key (never an OpenAI token): ").strip()
    target = destination(key)
    if not target["workspace"] or not target["key_id"]:
        raise Stop("Missing workspace or key identity.")
    print("Workspace", target["workspace"], "| Project", target["project"] or "workspace default")
    print("Only ask MODEL --sync shares model family, random report ID and token counts.")
    print("Each accepted report uses one workspace request. The key is saved locally.")
    if input("Type pair to save this destination: ") != "pair":
        raise Stop("Pairing cancelled.")
    save({**record, "reporting": {"key": key, "target": target}})


def report(key, model, usage):
    counts = {k: usage.get(k) for k in ("input_tokens", "output_tokens")}
    if not all(type(v) is int and 0 <= v <= 10_000_000 for v in counts.values()):
        print("Usage incomplete. No report sent.", file=sys.stderr)
        return
    family = "codex" if "codex" in model.lower() else "gpt" if model.startswith("gpt-") else "other"
    body = dict(action="subscription", request_id=uuid.uuid4().hex, family=family, **counts)
    try:
        result = read(REPORTS, body, key)
        if result["action"] != "subscription" or result["request_id"] != body["request_id"]:
            raise ValueError
    except Exception:
        print("Usage sync unconfirmed. Check the dashboard. No inference retry.", file=sys.stderr)
        return
    print("Usage reported to CodeYield.", file=sys.stderr)


def main(args):
    sync = len(args) == 3 and args[0] == "ask" and args[2] == "--sync"
    if args not in (["login"], ["logout"], ["models"], ["pair"], ["unpair"]) and not (
            sync or (len(args) == 2 and args[0] == "ask" and args[1] != "--sync")):
        raise Stop("Usage: python connector.py login | models | pair | unpair | ask MODEL [--sync] | logout")
    ROOT.mkdir(mode=0o700, exist_ok=True)
    if ROOT.is_symlink() or ROOT.stat().st_uid != os.getuid() or ROOT.stat().st_mode & 0o077:
        raise Stop("Session directory must be private and owned by you.")
    with (ROOT / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not FILE.exists():
            save({"host": uuid.uuid4().urn})
        record = json.loads(FILE.read_text())
        if args == ["pair"]:
            pair(record)
            return
        if args == ["unpair"]:
            record.pop("reporting", None)
            save(record)
            print("Local pairing removed. Revoke the key in CodeYield if no longer needed.")
            return
        if args == ["login"]:
            login(record)
            print("Connected.")
            return
        if args == ["logout"]:
            logout(record)
            print("Signed out.")
            return
        print("Using ChatGPT plan | Manage usage:", USAGE, file=sys.stderr)
        if args == ["models"]:
            for model in read(API + "/models", token=access(record))["data"]:
                print(model["id"])
            return
        check_scope(record)
        if sync:
            binding = record.get("reporting")
            if not binding or destination(binding["key"]) != binding["target"]:
                raise Stop("Pair this workspace before syncing. No prompt sent.")
            print("Sharing token counts and model family with workspace", binding["target"]["workspace"],
                  "| Project", binding["target"]["project"] or "default", file=sys.stderr)
        prompt = input("Prompt > ")
        if not prompt.strip():
            raise Stop("Empty prompt.")
        data = dict(model=args[1], stream=True, store=False,
                    input=[dict(role="user", content=prompt)])
        with request(API + "/responses", data, access(record)) as response:
            usage = stream(response)
        if sync:
            report(binding["key"], args[1], usage)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Stop as exc:
        sys.exit(str(exc))
    except HTTPError as exc:
        sys.exit(f"OpenAI HTTP {exc.code}. Check authorization and usage at {USAGE}")
    except Exception as exc:
        sys.exit(f"Operation failed ({type(exc).__name__}). No automatic retry.")
