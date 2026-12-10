import hmac
import json
import os
import re
import secrets
import threading
import time
import zlib
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Dict

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DADOS_DIR = os.environ.get("PORTAL_DADOS") or os.path.join(BASE_DIR, "portal_dados")
CHAVE_ARQ = os.environ.get("PORTAL_CHAVE_ARQ") or os.path.join(BASE_DIR, "portal_chave.txt")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")

MAX_ENVIO = 30 * 1024 * 1024
MAX_PAGINA = 5 * 1024 * 1024

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Robots-Tag": "noindex, nofollow",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Strict-Transport-Security": "max-age=31536000",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
}


def obter_chave() -> str:
    env_key = os.environ.get("PORTAL_CHAVE", "").strip()
    if env_key:
        return env_key
    if os.path.exists(CHAVE_ARQ):
        with open(CHAVE_ARQ, "r", encoding="utf-8") as f:
            return f.read().strip()
    nova = secrets.token_urlsafe(30)
    with open(CHAVE_ARQ, "w", encoding="utf-8") as f:
        f.write(nova)
    print(f"\nCHAVE DE PUBLICAÇÃO GERADA:\n\n  {nova}\n")
    return nova


CHAVE = obter_chave()


class CachePortal:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.paginas: Dict[str, bytes] = {}
        self.atualizado: str | None = None

    def carregar_disco(self) -> None:
        os.makedirs(DADOS_DIR, exist_ok=True)
        carregadas: Dict[str, bytes] = {}
        for nome in os.listdir(DADOS_DIR):
            if nome.endswith(".html"):
                tok = nome[:-5]
                if TOKEN_RE.match(tok):
                    with open(os.path.join(DADOS_DIR, nome), "rb") as f:
                        carregadas[tok] = f.read()
        with self.lock:
            self.paginas = carregadas
            if self.paginas:
                self.atualizado = datetime.now().strftime("%d/%m/%Y %H:%M")

    def obter(self, token: str) -> bytes | None:
        with self.lock:
            return self.paginas.get(token)

    def info(self) -> dict:
        with self.lock:
            return {
                "ok": True,
                "paginas": len(self.paginas),
                "atualizado": self.atualizado,
            }

    def salvar_publicacao(self, novas: Dict[str, bytes], completo: bool) -> int:
        os.makedirs(DADOS_DIR, exist_ok=True)
        with self.lock:
            for tok, html_bytes in novas.items():
                if self.paginas.get(tok) != html_bytes:
                    tmp = os.path.join(DADOS_DIR, f"{tok}.tmp")
                    alvo = os.path.join(DADOS_DIR, f"{tok}.html")
                    with open(tmp, "wb") as f:
                        f.write(html_bytes)
                    os.replace(tmp, alvo)

            if completo:
                for tok in list(self.paginas.keys()):
                    if tok not in novas:
                        try:
                            os.remove(os.path.join(DADOS_DIR, f"{tok}.html"))
                        except OSError:
                            pass

            self.paginas = novas
            self.atualizado = datetime.now().strftime("%d/%m/%Y %H:%M")
            return len(self.paginas)


cache = CachePortal()


@asynccontextmanager
async def lifespan(app: FastAPI):
    cache.carregar_disco()
    yield


app = FastAPI(
    title="Portal Conta Corrente",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
)


@app.middleware("http")
async def aplicar_headers(request: Request, call_next):
    response = await call_next(request)
    for k, v in SECURITY_HEADERS.items():
        response.headers[k] = v
    return response


def exigir_chave(authorization: str | None) -> None:
    ok = bool(
        authorization
        and authorization.startswith("Bearer ")
        and hmac.compare_digest(authorization[7:].strip().encode("utf-8"), CHAVE.encode("utf-8"))
    )
    if not ok:
        time.sleep(0.5)
        raise HTTPException(status_code=401, detail={"ok": False, "erro": "chave incorreta"})


@app.get("/_health")
async def health():
    return cache.info()


@app.get("/robots.txt", response_class=PlainTextResponse)
async def robots():
    return "User-agent: *\nDisallow: /\n"


@app.get("/_status")
async def status_portal(authorization: str | None = Header(default=None)):
    exigir_chave(authorization)
    return cache.info()


@app.post("/_publicar")
async def publicar(
    request: Request,
    authorization: str | None = Header(default=None),
    content_encoding: str | None = Header(default=None),
):
    exigir_chave(authorization)

    bruto = await request.body()
    if not bruto or len(bruto) > MAX_ENVIO:
        return JSONResponse(status_code=413, content={"ok": False, "erro": "tamanho inválido"})

    try:
        if (content_encoding or "").lower() == "gzip":
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            bruto = decomp.decompress(bruto, 4 * MAX_ENVIO)
        payload = json.loads(bruto.decode("utf-8"))
        paginas_raw = payload.get("paginas")
        if not isinstance(paginas_raw, dict):
            raise ValueError("formato inválido")

        novas: Dict[str, bytes] = {}
        for tok, html_str in paginas_raw.items():
            if not isinstance(tok, str) or not TOKEN_RE.match(tok):
                raise ValueError("token inválido")
            if not isinstance(html_str, str):
                raise ValueError("html inválido")
            html_bytes = html_str.encode("utf-8")
            if len(html_bytes) > MAX_PAGINA:
                raise ValueError("página excede tamanho máximo")
            novas[tok] = html_bytes
    except Exception:
        return JSONResponse(status_code=400, content={"ok": False, "erro": "conteúdo inválido"})

    total = cache.salvar_publicacao(novas, bool(payload.get("completo")))
    return {"ok": True, "paginas": total}


@app.get("/", response_class=HTMLResponse)
async def raiz():
    return (
        "<!doctype html><meta charset=utf-8><title>Acesso restrito</title>"
        "<p style='font-family:sans-serif'>Acesso restrito. Use o link enviado pela empresa.</p>"
    )


@app.get("/{token}/", response_class=HTMLResponse)
@app.get("/{token}", response_class=HTMLResponse)
async def ver_pagina(token: str):
    if not TOKEN_RE.match(token):
        return Response(
            status_code=404,
            media_type="text/html; charset=utf-8",
            content=(
                "<!doctype html><meta charset=utf-8><title>Não encontrado</title>"
                "<p style='font-family:sans-serif'>Link inválido ou expirado. Peça um novo link à empresa.</p>"
            ),
        )

    html_bytes = cache.obter(token)
    if html_bytes is None:
        return Response(
            status_code=404,
            media_type="text/html; charset=utf-8",
            content=(
                "<!doctype html><meta charset=utf-8><title>Não encontrado</title>"
                "<p style='font-family:sans-serif'>Link inválido ou expirado. Peça um novo link à empresa.</p>"
            ),
        )

    return Response(status_code=200, media_type="text/html; charset=utf-8", content=html_bytes)