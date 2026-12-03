"""Minimal self-hosted OAuth 2.1 authorization server for Browser AI's MCP endpoint.

Implements authorization-code flow with mandatory PKCE S256, resource indicators,
OAuth AS + protected-resource discovery, and Dynamic Client Registration (public clients).
No third-party identity provider is used. The existing BROWSER_AI_TOKEN is the
owner credential entered only on the HTTPS authorization page.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import httpx
import time
from pathlib import Path
from urllib.parse import urlencode, urlparse


from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from starlette.routing import Route

from workspace import _session

ISSUER = (os.getenv("BROWSER_AI_ISSUER") or os.getenv("RENDER_EXTERNAL_URL") or "https://browser-ai.onrender.com").rstrip("/")
RESOURCE = os.getenv("BROWSER_AI_RESOURCE", ISSUER + "/mcp")
TOKEN_SECRET = hmac.new(
    os.getenv("BROWSER_AI_TOKEN", "").encode(),
    b"browser-ai-oauth-access-token-v1",
    hashlib.sha256,
).digest()
SCOPE = "browser:access"
CODE_TTL = 300
TXN_TTL = 600
ACCESS_TTL = 3600
STORE_DIR = Path(os.getenv("OAUTH_STORE_DIR", "/tmp/browser-ai-oauth"))
CLIENTS_FILE = STORE_DIR / "clients.json"
_lock = threading.RLock()
_clients_cache = None
_auth_transactions = {}
_auth_codes = {}
_cimd_cache = {}
CIMD_CLIENT_ID = "https://chatgpt.com/oauth/client.json"
CIMD_CACHE_TTL = 300
MAX_CIMD_BYTES = 32768


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _json_response(data, status=200, headers=None):
    return JSONResponse(data, status_code=status, headers=headers or {})


def _load_clients():
    global _clients_cache
    with _lock:
        if _clients_cache is not None:
            return _clients_cache
        STORE_DIR.mkdir(parents=True, exist_ok=True)
        try:
            raw = json.loads(CLIENTS_FILE.read_text("utf-8"))
            _clients_cache = raw if isinstance(raw, dict) else {}
        except (OSError, ValueError):
            _clients_cache = {}
        return _clients_cache


def _save_clients():
    with _lock:
        STORE_DIR.mkdir(parents=True, exist_ok=True)
        temp = CLIENTS_FILE.with_suffix(".tmp")
        temp.write_text(json.dumps(_clients_cache or {}, separators=(",", ":")), encoding="utf-8")
        try:
            os.chmod(temp, 0o600)
        except OSError:
            pass
        os.replace(temp, CLIENTS_FILE)


def _valid_redirect(uri: str) -> bool:
    try:
        p = urlparse(uri)
        if p.scheme != "https" or p.hostname != "chatgpt.com" or p.port not in (None, 443):
            return False
        if p.username or p.password or p.query or p.fragment:
            return False
        if p.path == "/connector_platform_oauth_redirect":
            return True
        return bool(re.fullmatch(r"/connector/oauth/[A-Za-z0-9_-]{1,128}", p.path))
    except ValueError:
        return False


def _prune():
    now = int(time.time())
    for key, value in list(_auth_transactions.items()):
        if value["expires_at"] < now:
            _auth_transactions.pop(key, None)
    for key, value in list(_auth_codes.items()):
        if value["expires_at"] < now:
            _auth_codes.pop(key, None)



async def _get_client(client_id: str):
    """Resolve a registered DCR client or ChatGPT's stable CIMD identity."""
    local = _load_clients().get(client_id)
    if local:
        return local

    # Only fetch OpenAI's documented, fixed ChatGPT client metadata URLs.
    # This deliberately rejects arbitrary client_id URLs to avoid SSRF.
    if not (
        client_id == CIMD_CLIENT_ID
        or re.fullmatch(r"https://chatgpt\.com/oauth/(?:[A-Za-z0-9_-]{1,128}/)?client\.json", client_id)
    ):
        return None

    cached = _cimd_cache.get(client_id)
    now = int(time.time())
    if cached and cached[0] > now:
        return cached[1]

    try:
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=False, trust_env=False) as client:
            response = await client.get(client_id, headers={"Accept": "application/json"})
        if response.status_code != 200 or len(response.content) > MAX_CIMD_BYTES:
            return None
        metadata = response.json()
    except Exception:
        return None

    redirects = metadata.get("redirect_uris") if isinstance(metadata, dict) else None
    auth_methods = metadata.get("token_endpoint_auth_methods_supported", []) if isinstance(metadata, dict) else []
    legacy_auth_method = metadata.get("token_endpoint_auth_method", "") if isinstance(metadata, dict) else ""
    grants = metadata.get("grant_types", ["authorization_code"]) if isinstance(metadata, dict) else []
    responses = metadata.get("response_types", ["code"]) if isinstance(metadata, dict) else []
    if (
        not isinstance(metadata, dict)
        or metadata.get("client_id") != client_id
        or not isinstance(redirects, list) or not redirects or len(redirects) > 10
        or any(not isinstance(uri, str) or not _valid_redirect(uri) for uri in redirects)
        or (
            not (
                isinstance(auth_methods, list) and "none" in auth_methods
            )
            and legacy_auth_method != "none"
        )
        or not isinstance(grants, list) or "authorization_code" not in grants
        or not isinstance(responses, list) or "code" not in responses
    ):
        return None

    resolved = {
        "redirect_uris": redirects,
        "client_name": str(metadata.get("client_name", "ChatGPT"))[:100],
        "created_at": now,
        "cimd": True,
    }
    _cimd_cache[client_id] = (now + CIMD_CACHE_TTL, resolved)
    return resolved


def _jwt_encode(claims: dict) -> str:
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64(json.dumps(claims, separators=(",", ":")).encode())
    signing_input = f"{header}.{payload}".encode()
    signature = _b64(hmac.new(TOKEN_SECRET, signing_input, hashlib.sha256).digest())
    return f"{header}.{payload}.{signature}"


def validate_access_token(token: str) -> bool:
    if not token or len(token) > 8192 or not TOKEN_SECRET:
        return False
    try:
        head, payload, signature = token.split(".")
        signing_input = f"{head}.{payload}".encode()
        expected = _b64(hmac.new(TOKEN_SECRET, signing_input, hashlib.sha256).digest())
        if not hmac.compare_digest(signature, expected):
            return False
        header = json.loads(_unb64(head))
        claims = json.loads(_unb64(payload))
        now = int(time.time())
        return (
            header.get("alg") == "HS256"
            and header.get("typ") == "JWT"
            and claims.get("iss") == ISSUER
            and claims.get("aud") == RESOURCE
            and isinstance(claims.get("exp"), int)
            and claims["exp"] > now
            and claims.get("scope") == SCOPE
            and claims.get("resource") == RESOURCE
            and isinstance(claims.get("nbf"), int)
            and claims["nbf"] <= now
            and claims.get("sub") == "browser-ai-owner"
        )
    except (ValueError, TypeError, KeyError, json.JSONDecodeError):
        return False


async def protected_resource_metadata(request: Request):
    return _json_response({
        "resource": RESOURCE,
        "authorization_servers": [ISSUER],
        "scopes_supported": [SCOPE],
        "bearer_methods_supported": ["header"],
        "resource_documentation": ISSUER,
    })


async def authorization_server_metadata(request: Request):
    return _json_response({
        "issuer": ISSUER,
        "authorization_endpoint": ISSUER + "/oauth/authorize",
        "token_endpoint": ISSUER + "/oauth/token",
        "registration_endpoint": ISSUER + "/oauth/register",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "token_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": [SCOPE],
        "authorization_response_iss_parameter_supported": True,
        "client_id_metadata_document_supported": True,
    })


async def register_client(request: Request):
    global _clients_cache
    try:
        data = await request.json()
        redirects = data.get("redirect_uris")
        if not isinstance(redirects, list) or not redirects or len(redirects) > 10:
            raise ValueError("redirect_uris must contain 1–10 URLs")
        if any(not isinstance(uri, str) or not _valid_redirect(uri) for uri in redirects):
            raise ValueError("Only approved HTTPS ChatGPT callback URLs are allowed")
        grants = data.get("grant_types", ["authorization_code"])
        responses = data.get("response_types", ["code"])
        if grants != ["authorization_code"] or responses != ["code"]:
            raise ValueError("Only authorization_code grant and code response are supported")
        auth_method = data.get("token_endpoint_auth_method", "none")
        if auth_method != "none":
            raise ValueError("Only public clients using token_endpoint_auth_method=none are supported")
        with _lock:
            clients = _load_clients()
            if len(clients) >= 100:
                raise ValueError("Client registration limit reached")
            client_id = "browserai_" + secrets.token_urlsafe(24)
            clients[client_id] = {
                "redirect_uris": redirects,
                "client_name": str(data.get("client_name", "MCP client"))[:100],
                "created_at": int(time.time()),
            }
            _clients_cache = clients
            _save_clients()
        return _json_response({
            "client_id": client_id,
            "client_name": clients[client_id]["client_name"],
            "redirect_uris": redirects,
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        }, 201)
    except ValueError as exc:
        return _json_response({"error": "invalid_client_metadata", "error_description": str(exc)}, 400)
    except Exception:
        return _json_response({"error": "invalid_client_metadata"}, 400)


def _error_page(message: str, status=400):
    return HTMLResponse(
        "<!doctype html><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Browser AI</title><main style='font:16px system-ui;max-width:560px;margin:12vh auto;padding:24px'>"
        "<h2>Browser AI — ошибка авторизации</h2><p>" + message.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;") +
        "</p></main>", status_code=status
    )


def _auth_page(txn_id: str, csrf: str, needs_login: bool, client_name: str):
    login = (
        "<label>Ключ владельца (BROWSER_AI_TOKEN)<input name='owner_token' type='password' autocomplete='current-password' required "
        "style='display:block;width:100%;box-sizing:border-box;padding:12px;margin:8px 0 16px'></label>"
        if needs_login else ""
    )
    return HTMLResponse(
        "<!doctype html><html lang='ru'><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Разрешение Browser AI</title><body style='font:16px system-ui;background:#101522;color:#eef2ff;display:grid;place-items:center;min-height:100vh;margin:0'>"
        "<main style='width:min(440px,88vw);padding:26px;background:#1b2435;border-radius:16px'>"
        "<h2>Подключение Browser AI</h2><p>Приложение <b>" + client_name.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;") +
        "</b> запрашивает доступ к облачному браузеру и рабочему пространству.</p>"
        "<p style='color:#b8c2d8'>Разрешение включает просмотр страниц, заполнение полей, а также запросы на нажатия и скачивания. "
        "Подтверждение отдельных нажатий и скачиваний по-прежнему требуется отдельно.</p>"
        "<form method='post' action='/oauth/authorize'><input type='hidden' name='transaction_id' value='" + txn_id +
        "'><input type='hidden' name='csrf' value='" + csrf + "'>" + login +
        "<button name='decision' value='approve' style='width:100%;padding:13px;border:0;border-radius:9px;background:#7898ff;font-weight:700'>Разрешить доступ</button>"
        "<button name='decision' value='deny' style='width:100%;padding:13px;margin-top:8px;border:1px solid #53617b;border-radius:9px;background:transparent;color:#eef2ff'>Отказать</button>"
        "</form><p style='font-size:12px;color:#aab6ce'>Вводи ключ только на защищённой странице browser-ai.onrender.com. Не передавай его в чат.</p>"
        "</main></body></html>"
    )


async def authorize(request: Request):
    if request.method == "GET":
        params = request.query_params
        client_id = params.get("client_id", "")
        redirect_uri = params.get("redirect_uri", "")
        challenge = params.get("code_challenge", "")
        resource = params.get("resource", "")
        state = params.get("state", "")
        if (
            params.get("response_type") != "code"
            or params.get("code_challenge_method") != "S256"
            or not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", challenge)
            or resource != RESOURCE
            or len(state) > 512
            or not _valid_redirect(redirect_uri)
        ):
            return _error_page("Запрос OAuth некорректен. Проверь адрес сервера и параметры PKCE/resource.")
        client = await _get_client(client_id)
        if not client or redirect_uri not in client["redirect_uris"]:
            return _error_page("OAuth-клиент не зарегистрирован или адрес возврата не разрешён.", 401)
        if params.get("scope") not in (None, "", SCOPE):
            return _error_page("Запрошено неизвестное разрешение.")
        txn_id, csrf = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        with _lock:
            _prune()
            _auth_transactions[txn_id] = {
                "csrf": csrf, "client_id": client_id, "redirect_uri": redirect_uri,
                "challenge": challenge, "resource": resource, "state": state,
                "expires_at": int(time.time()) + TXN_TTL,
            }
        return _auth_page(txn_id, csrf, not bool(_session(request)), client.get("client_name", "MCP client"))
    try:
        form = await request.form()
        txn_id = str(form.get("transaction_id", ""))
        csrf = str(form.get("csrf", ""))
        with _lock:
            _prune()
            txn = _auth_transactions.get(txn_id)
            if not txn or not hmac.compare_digest(txn["csrf"], csrf):
                return _error_page("Сессия авторизации истекла. Начни подключение заново.", 400)
            _auth_transactions.pop(txn_id, None)
        if not _session(request):
            supplied = str(form.get("owner_token", ""))
            expected = os.getenv("BROWSER_AI_TOKEN", "")
            if not expected or not hmac.compare_digest(supplied.encode(), expected.encode()):
                return _error_page("Неверный ключ владельца. Закрой окно и начни подключение заново.", 401)
        if form.get("decision") != "approve":
            query = {"error": "access_denied", "error_description": "User denied access", "iss": ISSUER}
            if txn["state"]:
                query["state"] = txn["state"]
            return RedirectResponse(txn["redirect_uri"] + "?" + urlencode(query), status_code=302)
        code = secrets.token_urlsafe(32)
        with _lock:
            _auth_codes[code] = {
                "client_id": txn["client_id"], "redirect_uri": txn["redirect_uri"],
                "challenge": txn["challenge"], "resource": txn["resource"],
                "expires_at": int(time.time()) + CODE_TTL,
            }
        query = {"code": code, "iss": ISSUER}
        if txn["state"]:
            query["state"] = txn["state"]
        return RedirectResponse(txn["redirect_uri"] + "?" + urlencode(query), status_code=302)
    except Exception:
        return _error_page("Не удалось завершить авторизацию. Попробуй подключиться заново.", 400)


async def token(request: Request):
    try:
        form = await request.form()
        if form.get("grant_type") != "authorization_code":
            return _json_response({"error": "unsupported_grant_type"}, 400, {"Cache-Control": "no-store"})
        code = str(form.get("code", ""))
        client_id = str(form.get("client_id", ""))
        redirect_uri = str(form.get("redirect_uri", ""))
        verifier = str(form.get("code_verifier", ""))
        resource = str(form.get("resource", ""))
        client = await _get_client(client_id)
        if not client or not _valid_redirect(redirect_uri) or redirect_uri not in client["redirect_uris"]:
            return _json_response({"error": "invalid_client"}, 401, {"Cache-Control": "no-store"})
        if not re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", verifier):
            return _json_response({"error": "invalid_grant", "error_description": "Invalid PKCE verifier"}, 400, {"Cache-Control": "no-store"})
        with _lock:
            _prune()
            record = _auth_codes.get(code)
            if not record or record["expires_at"] < int(time.time()):
                return _json_response({"error": "invalid_grant"}, 400, {"Cache-Control": "no-store"})
            expected_challenge = _b64(hashlib.sha256(verifier.encode()).digest())
            if (
                record["client_id"] != client_id
                or record["redirect_uri"] != redirect_uri
                or record["resource"] != RESOURCE
                or resource != RESOURCE
                or not hmac.compare_digest(record["challenge"], expected_challenge)
            ):
                return _json_response({"error": "invalid_grant"}, 400, {"Cache-Control": "no-store"})
            # Consume only after all binding checks succeed; a bad PKCE attempt
            # must not be able to invalidate a legitimate authorization code.
            _auth_codes.pop(code, None)
        now = int(time.time())
        access_token = _jwt_encode({
            "iss": ISSUER, "sub": "browser-ai-owner", "aud": RESOURCE,
            "iat": now, "nbf": now, "exp": now + ACCESS_TTL, "jti": secrets.token_urlsafe(16),
            "scope": SCOPE, "resource": RESOURCE,
        })
        return _json_response({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": ACCESS_TTL,
            "scope": SCOPE,
        }, 200, {"Cache-Control": "no-store", "Pragma": "no-cache"})
    except Exception:
        return _json_response({"error": "invalid_request"}, 400, {"Cache-Control": "no-store"})


class OAuthBearerAuthMiddleware:
    """Mixed-mode MCP auth: discovery/listing is public; every tool call needs OAuth."""

    def __init__(self, app):
        self.app = app
        self.metadata_url = ISSUER + "/.well-known/oauth-protected-resource/mcp"

    async def __call__(self, scope, receive, send):
        if (
            scope.get("type") != "http"
            or not scope.get("path", "").startswith("/mcp")
            or scope.get("method") != "POST"
        ):
            return await self.app(scope, receive, send)

        chunks = []
        more_body = True
        while more_body:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunks.append(message.get("body", b""))
            more_body = message.get("more_body", False)
        body = b"".join(chunks)

        async def replay_receive():
            nonlocal body
            if body is not None:
                current, body = body, None
                return {"type": "http.request", "body": current, "more_body": False}
            return await receive()

        try:
            payload = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            return await self.app(scope, replay_receive, send)

        def contains_tool_call(item):
            if isinstance(item, list):
                return any(contains_tool_call(entry) for entry in item)
            return (
                isinstance(item, dict)
                and item.get("jsonrpc") == "2.0"
                and item.get("method") == "tools/call"
            )

        is_tool_call = contains_tool_call(payload)
        if not is_tool_call:
            return await self.app(scope, replay_receive, send)

        headers = dict(scope.get("headers", []))
        auth = headers.get(b"authorization", b"").decode("latin1")
        token_value = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        if validate_access_token(token_value):
            return await self.app(scope, replay_receive, send)

        challenge = (
            f'Bearer resource_metadata="{self.metadata_url}", '
            'error="invalid_token", error_description="Browser AI login is required."'
        )

        # A JSON-RPC batch has no single request id for an MCP auth challenge.
        # Return HTTP 401 so the client can start OAuth rather than silently
        # accepting or executing any unauthenticated tool call in the batch.
        if isinstance(payload, list):
            response = JSONResponse(
                {"error": "Unauthorized"},
                status_code=401,
                headers={"WWW-Authenticate": challenge, "Cache-Control": "no-store"},
            )
            return await response(scope, receive, send)

        request_id = payload.get("id")
        if request_id is None:
            return await JSONResponse({}, status_code=202)(scope, receive, send)
        result = {
            "content": [{"type": "text", "text": "Authentication required. Connect your Browser AI account to continue."}],
            "_meta": {"mcp/www_authenticate": [challenge]},
            "isError": True,
        }
        response = JSONResponse(
            {"jsonrpc": "2.0", "id": request_id, "result": result},
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )
        return await response(scope, receive, send)


def oauth_routes():
    return [
        Route("/.well-known/oauth-protected-resource/mcp", protected_resource_metadata, methods=["GET"]),
        Route("/.well-known/oauth-protected-resource", protected_resource_metadata, methods=["GET"]),
        Route("/.well-known/oauth-authorization-server", authorization_server_metadata, methods=["GET"]),
        Route("/oauth/register", register_client, methods=["POST"]),
        Route("/oauth/authorize", authorize, methods=["GET", "POST"]),
        Route("/oauth/token", token, methods=["POST"]),
    ]
