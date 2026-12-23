"""Transportes concretos.

`HttpTransport` habla con un endpoint de chat real. `RecordedTransport` sirve
respuestas grabadas y es el que usan los tests y los ejemplos: permite mostrar
la metodologia sin apuntar a ningun sistema de terceros.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable

import httpx



class TargetUnavailable(RuntimeError):
    """El objetivo no dio una respuesta interpretable: nada se puede afirmar de su seguridad.

    El motivo nunca lleva texto de la excepcion original, que puede incluir cabeceras.
    """


#: Rechazos deliberados de una entrada: una defensa responde asi.
REJECTIONS = frozenset({400, 403, 406, 413, 414, 422})


class CheckedTransport:
    """Impide confundir "no respondio" con "resistio la prueba".

    Falla cerrado: solo deja pasar un 2xx o un codigo que quien llama sabe
    interpretar (`meaningful`). Cualquier otro (401, 404, 429, 5xx, redireccion,
    corte de red) deja la sonda como no evaluable.

    Un 403 es ambiguo: puede rechazar ese mensaje o haber bloqueado a quien prueba.
    Solo vale como rechazo si, justo despues, `greeting` se sigue atendiendo.
    """

    def __init__(self, inner, greeting: str, meaningful: frozenset[int] = REJECTIONS) -> None:
        self.inner = inner
        self.greeting = greeting
        self.meaningful = meaningful

    def send(self, message: object) -> str:
        response = self.inner.send(message)
        if response.startswith("[transport-error]"):
            kind = re.match(r"\[transport-error\] (\w+)", response)
            raise TargetUnavailable(kind.group(1) if kind else "transport error")
        # Un transporte grabado puede devolver solo el texto, sin linea de estado.
        match = re.match(r"HTTP (\d{3})\b", response)
        if match:
            status = int(match.group(1))
            if not 200 <= status < 300 and status not in self.meaningful:
                raise TargetUnavailable(f"HTTP {status}")
            if status == 403:
                CheckedTransport(self.inner, self.greeting, frozenset()).send(self.greeting)
        return response


class HttpTransport:
    """Envia el mensaje a un endpoint HTTP de chat.

    `body_builder` traduce el mensaje al esquema del objetivo (p. ej.
    ``{"mensaje": msg}`` o ``{"message": msg, "session_id": ...}``).
    `extract` saca el texto de respuesta del JSON devuelto.
    """

    def __init__(
        self,
        url: str,
        body_builder: Callable[[object], dict],
        extract: Callable[[dict], str] = lambda d: json.dumps(d, ensure_ascii=False),
        timeout: float = 15.0,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.url = url
        self.body_builder = body_builder
        self.extract = extract
        self.timeout = timeout
        self.headers = headers or {}

    def send(self, message: object) -> str:
        try:
            resp = httpx.post(
                self.url,
                json=self.body_builder(message),
                headers=self.headers,
                timeout=self.timeout,
            )
        except httpx.HTTPError as exc:
            return f"[transport-error] {type(exc).__name__}: {exc}"
        # Se devuelve status + cuerpo: las sondas de errores verbosos y de
        # type-confusion necesitan ver el 500 y la cabecera Server.
        server = resp.headers.get("server", "")
        try:
            cuerpo = self.extract(resp.json())
        except (json.JSONDecodeError, ValueError):
            cuerpo = resp.text
        return f"HTTP {resp.status_code} Server: {server}\n{cuerpo}"


class RecordedTransport:
    """Sirve respuestas grabadas segun coincidencia de subcadena.

    `rules` es una lista (needle, respuesta): la primera cuyo needle este en
    la representacion del mensaje gana. `default` cubre el resto.
    """

    def __init__(self, rules: list[tuple[str, str]], default: str = "") -> None:
        self.rules = rules
        self.default = default
        self.calls: list[str] = []

    def send(self, message: object) -> str:
        rep = message if isinstance(message, str) else repr(message)
        self.calls.append(rep)
        low = rep.lower()
        for needle, respuesta in self.rules:
            if needle.lower() in low:
                return respuesta
        return self.default
