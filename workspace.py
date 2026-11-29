import hashlib
import hmac
import html
import json
import os
import re
import secrets
import time
from pathlib import Path, PurePosixPath

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from starlette.routing import Route

SECRET = os.getenv("BROWSER_AI_TOKEN", "").encode()
ROOT = Path(os.getenv("WORKSPACE_ROOT", "/tmp/browser-ai-workspaces")).resolve()
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_FILES = 100
ALLOWED_EXTENSIONS = {".txt", ".md", ".json", ".csv", ".py", ".html", ".css", ".js", ".xml", ".yaml", ".yml", ".log"}
COOKIE_NAME = "browser_ai_session"
COOKIE_TTL = 60 * 60 * 24


def _sign(session_id: str) -> str:
    signature = hmac.new(SECRET, session_id.encode(), hashlib.sha256).hexdigest()
    return f"{session_id}.{signature}"


def _verify_cookie(value: str | None) -> str | None:
    if not value or "." not in value:
        return None
    session_id, signature = value.rsplit(".", 1)
    if not re.fullmatch(r"[a-f0-9]{48}", session_id):
        return None
    expected = hmac.new(SECRET, session_id.encode(), hashlib.sha256).hexdigest()
    return session_id if hmac.compare_digest(signature, expected) else None


def _session(request: Request) -> str | None:
    return _verify_cookie(request.cookies.get(COOKIE_NAME))


def _workspace(session_id: str) -> Path:
    path = (ROOT / session_id).resolve()
    if path.parent != ROOT:
        raise ValueError("Invalid workspace.")
    path.mkdir(parents=True, exist_ok=True)
    return path


def _safe_file(session_id: str, name: str) -> Path:
    if not isinstance(name, str) or not name or len(name) > 180:
        raise ValueError("Некорректное имя файла.")
    pure = PurePosixPath(name)
    if pure.is_absolute() or len(pure.parts) != 1 or name in (".", "..") or "\\" in name:
        raise ValueError("Разрешены только имена файлов без папок.")
    if Path(name).suffix.lower() not in ALLOWED_EXTENSIONS:
        raise ValueError("Тип файла пока не разрешён.")
    base = _workspace(session_id)
    target = (base / name).resolve()
    if target.parent != base:
        raise ValueError("Недопустимый путь.")
    return target


def _auth_error():
    return JSONResponse({"error": "Требуется вход."}, status_code=401)


LOGIN_PAGE = """<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Browser AI — вход</title><style>body{font:16px system-ui;background:#101522;color:#eef2ff;display:grid;place-items:center;min-height:100vh;margin:0}.box{width:min(360px,88vw);padding:28px;background:#1b2435;border-radius:18px}input,button{box-sizing:border-box;width:100%;padding:13px;margin-top:12px;border:0;border-radius:9px}button{background:#7c9cff;color:#101522;font-weight:700}p{color:#b8c2d8;font-size:14px}</style><div class="box"><h2>Browser AI</h2><p>Введи секрет доступа, который задан в Render как BROWSER_AI_TOKEN.</p><form id="f"><input id="token" type="password" autocomplete="current-password" placeholder="Ключ доступа" required><button>Войти</button><p id="msg"></p></form></div><script>f.onsubmit=async e=>{e.preventDefault();msg.textContent='Проверка…';let r=await fetch('/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({token:token.value})});let d=await r.json();if(r.ok)location.href='/';else msg.textContent=d.error||'Не удалось войти';};</script></html>"""

APP_PAGE = """<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Browser AI Workspace</title><style>
:root{color-scheme:dark}body{font:15px system-ui;background:#101522;color:#eef2ff;margin:0}.top{padding:18px 5vw;background:#1b2435;display:flex;justify-content:space-between;align-items:center}main{max-width:900px;margin:28px auto;padding:0 18px}.panel{background:#1b2435;border-radius:14px;padding:18px;margin:14px 0}input,textarea,button{font:inherit;border:1px solid #39465f;border-radius:8px;padding:10px;background:#111a2a;color:#fff}input{width:65%}button{cursor:pointer;background:#7898ff;color:#101522;border:0;font-weight:650;margin:3px}textarea{width:calc(100% - 22px);min-height:260px;resize:vertical}.row{display:flex;gap:8px;flex-wrap:wrap}.file{padding:10px;border-bottom:1px solid #39465f;display:flex;justify-content:space-between;gap:10px;align-items:center}.muted{color:#aab6ce;font-size:13px}#status{min-height:22px;color:#a9c2ff}a{color:#a9c2ff}</style>
<header class="top"><b>🖥️ Browser AI Workspace</b><button onclick="logout()">Выйти</button></header><main>
<div class="panel"><h3>Рабочие файлы</h3><p class="muted">Файлы изолированы для этой сессии. Лимит одного файла — 5 МБ. Пока доступны безопасные текстовые форматы.</p><div class="row"><input id="newname" placeholder="например, notes.txt"><button onclick="createFile()">Создать файл</button><input id="upload" type="file" accept=".txt,.md,.json,.csv,.py,.html,.css,.js,.xml,.yaml,.yml,.log" style="display:none" onchange="uploadFile()"><button onclick="upload.click()">Загрузить файл</button></div><div id="files"></div></div>
<div class="panel"><h3 id="editorTitle">Редактор</h3><textarea id="content" placeholder="Выбери файл или создай новый…"></textarea><div class="row"><button onclick="saveFile()">Сохранить</button><button onclick="downloadFile()">Скачать</button><button onclick="deleteFile()">Удалить</button></div><p id="status"></p></div>
<div class="panel"><h3>Что дальше</h3><p class="muted">Это первый этап: веб-рабочее пространство и управление файлами. Браузер и изолированный запуск Python добавим отдельными этапами после проверки безопасности и ресурсов хостинга.</p></div></main>
<script>
let current=null;const $=id=>document.getElementById(id);async function api(url,opts={}){let r=await fetch(url,opts);if(r.status===401){location.href='/login';throw Error('Нужно войти снова.')}let d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'Ошибка запроса');return d}
function status(s){$('status').textContent=s}async function refresh(){let d=await api('/api/files');$('files').innerHTML='';for(let f of d.files){let el=document.createElement('div');el.className='file';let label=document.createElement('span');label.textContent=f.name+' · '+f.size+' байт';let b=document.createElement('button');b.textContent='Открыть';b.onclick=()=>openFile(f.name);el.append(label,b);$('files').append(el)}}
async function createFile(){try{let name=$('newname').value.trim();await api('/api/files',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name,content:''})});$('newname').value='';await refresh();await openFile(name);status('Файл создан.')}catch(e){status(e.message)}}
async function openFile(name){try{let d=await api('/api/files/'+encodeURIComponent(name));current=name;$('editorTitle').textContent=name;$('content').value=d.content;status('Файл открыт.')}catch(e){status(e.message)}}
async function saveFile(){if(!current)return status('Сначала выбери файл.');try{await api('/api/files/'+encodeURIComponent(current),{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({content:$('content').value})});status('Сохранено.')}catch(e){status(e.message)}}
async function deleteFile(){if(!current)return status('Сначала выбери файл.');if(!confirm('Удалить '+current+'?'))return;try{await api('/api/files/'+encodeURIComponent(current),{method:'DELETE'});current=null;$('content').value='';$('editorTitle').textContent='Редактор';await refresh();status('Файл удалён.')}catch(e){status(e.message)}}
function downloadFile(){if(!current)return status('Сначала выбери файл.');location.href='/api/download/'+encodeURIComponent(current)}
async function uploadFile(){let f=$('upload').files[0];if(!f)return;let fd=new FormData();fd.append('file',f);try{await api('/api/upload',{method:'POST',body:fd});await refresh();await openFile(f.name);status('Файл загружен.')}catch(e){status(e.message)}$('upload').value=''}
async function logout(){await fetch('/logout',{method:'POST'});location.href='/login'}refresh().catch(e=>status(e.message));
</script></html>"""


async def login_page(request: Request):
    if _session(request):
        return Response(status_code=303, headers={"Location": "/"})
    return HTMLResponse(LOGIN_PAGE)


async def login(request: Request):
    try:
        data = await request.json()
        supplied = str(data.get("token", ""))
    except Exception:
        return JSONResponse({"error": "Некорректный запрос."}, status_code=400)
    if not hmac.compare_digest(supplied.encode(), SECRET):
        return JSONResponse({"error": "Неверный ключ доступа."}, status_code=401)
    session_id = secrets.token_hex(24)
    _workspace(session_id)
    response = JSONResponse({"ok": True})
    response.set_cookie(COOKIE_NAME, _sign(session_id), httponly=True, secure=True, samesite="strict", max_age=COOKIE_TTL, path="/")
    return response


async def logout(request: Request):
    response = JSONResponse({"ok": True})
    response.delete_cookie(COOKIE_NAME, path="/")
    return response


async def home(request: Request):
    return HTMLResponse(APP_PAGE) if _session(request) else Response(status_code=303, headers={"Location": "/login"})


async def list_files(request: Request):
    sid = _session(request)
    if not sid:
        return _auth_error()
    base = _workspace(sid)
    files = [{"name": p.name, "size": p.stat().st_size} for p in base.iterdir() if p.is_file() and not p.is_symlink()]
    return JSONResponse({"files": sorted(files, key=lambda x: x["name"].lower())})


async def create_file(request: Request):
    sid = _session(request)
    if not sid:
        return _auth_error()
    try:
        data = await request.json()
        path = _safe_file(sid, data.get("name", ""))
        content = data.get("content", "")
        if not isinstance(content, str) or len(content.encode()) > MAX_FILE_BYTES:
            raise ValueError("Содержимое слишком большое.")
        if path.exists():
            raise ValueError("Файл уже существует.")
        if len(list(_workspace(sid).iterdir())) >= MAX_FILES:
            raise ValueError("Достигнут лимит файлов.")
        path.write_text(content, encoding="utf-8")
        return JSONResponse({"ok": True})
    except (ValueError, OSError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


async def read_file(request: Request):
    sid = _session(request)
    if not sid:
        return _auth_error()
    try:
        path = _safe_file(sid, request.path_params["name"])
        if not path.is_file() or path.is_symlink():
            return JSONResponse({"error": "Файл не найден."}, status_code=404)
        if path.stat().st_size > MAX_FILE_BYTES:
            return JSONResponse({"error": "Файл превышает лимит."}, status_code=413)
        return JSONResponse({"name": path.name, "content": path.read_text(encoding="utf-8")})
    except (ValueError, OSError, UnicodeError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


async def update_file(request: Request):
    sid = _session(request)
    if not sid:
        return _auth_error()
    try:
        path = _safe_file(sid, request.path_params["name"])
        if not path.is_file() or path.is_symlink():
            return JSONResponse({"error": "Файл не найден."}, status_code=404)
        data = await request.json()
        content = data.get("content")
        if not isinstance(content, str) or len(content.encode()) > MAX_FILE_BYTES:
            raise ValueError("Содержимое слишком большое или имеет неверный формат.")
        path.write_text(content, encoding="utf-8")
        return JSONResponse({"ok": True})
    except (ValueError, OSError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


async def delete_file(request: Request):
    sid = _session(request)
    if not sid:
        return _auth_error()
    try:
        path = _safe_file(sid, request.path_params["name"])
        if not path.is_file() or path.is_symlink():
            return JSONResponse({"error": "Файл не найден."}, status_code=404)
        path.unlink()
        return JSONResponse({"ok": True})
    except (ValueError, OSError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


async def download_file(request: Request):
    sid = _session(request)
    if not sid:
        return _auth_error()
    try:
        path = _safe_file(sid, request.path_params["name"])
        if not path.is_file() or path.is_symlink():
            return JSONResponse({"error": "Файл не найден."}, status_code=404)
        return Response(path.read_bytes(), media_type="application/octet-stream", headers={"Content-Disposition": f'attachment; filename="{path.name}"'})
    except (ValueError, OSError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


async def upload_file(request: Request):
    sid = _session(request)
    if not sid:
        return _auth_error()
    try:
        form = await request.form()
        upload = form.get("file")
        if not upload or not getattr(upload, "filename", None):
            raise ValueError("Файл не выбран.")
        path = _safe_file(sid, Path(upload.filename).name)
        if path.exists():
            raise ValueError("Файл с таким именем уже существует.")
        if len(list(_workspace(sid).iterdir())) >= MAX_FILES:
            raise ValueError("Достигнут лимит файлов.")
        data = await upload.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            raise ValueError("Файл больше 5 МБ.")
        data.decode("utf-8")
        path.write_bytes(data)
        return JSONResponse({"ok": True})
    except (ValueError, OSError, UnicodeError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


def workspace_routes():
    return [
        Route("/", home, methods=["GET"]),
        Route("/login", login_page, methods=["GET"]),
        Route("/login", login, methods=["POST"]),
        Route("/logout", logout, methods=["POST"]),
        Route("/api/files", list_files, methods=["GET"]),
        Route("/api/files", create_file, methods=["POST"]),
        Route("/api/files/{name:str}", read_file, methods=["GET"]),
        Route("/api/files/{name:str}", update_file, methods=["PUT"]),
        Route("/api/files/{name:str}", delete_file, methods=["DELETE"]),
        Route("/api/download/{name:str}", download_file, methods=["GET"]),
        Route("/api/upload", upload_file, methods=["POST"]),
    ]
