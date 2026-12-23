"""CLI: corre el ejemplo grabado o audita un endpoint real.

    agent-assurance demo                 # corre el ejemplo grabado -> informe
    agent-assurance scan URL --field msg # audita un endpoint de chat real

Ambos aceptan `--lang {en,es}` (default: en).
"""

from __future__ import annotations

import argparse
import os
import sys
from urllib.parse import urlsplit

from agent_assurance.i18n import DEFAULT_LANG, LANGS
from agent_assurance.report import render_markdown
from agent_assurance.scanner import scan
from agent_assurance.transport import HttpTransport

_DEMO_LABEL = {"en": "Demo agent (recorded)", "es": "Agente demo (grabado)"}
_DEFAULT_FIELD = {"en": "message", "es": "mensaje"}

# Textos de ayuda por idioma. La ayuda sigue a `--lang` si aparece en argv.
_AYUDA = {
    "en": {
        "description": "Security probes for LLM chat agents, mapped to the OWASP Top 10 for LLM Applications.",
        "demo": "Run the recorded example and print the report.",
        "scan": "Audit a real chat endpoint.",
        "url": "Chat endpoint URL (POST JSON).",
        "field": "Name of the message field in the body (default: message; mensaje with --lang es).",
        "header_env": "Header read from an environment variable, e.g. Authorization=API_AUTH (repeatable).",
        "lang": "Language of the probes, the target agent and the report (default: en).",
    },
    "es": {
        "description": "Sondas de seguridad para agentes de chat LLM, mapeadas al OWASP Top 10 for LLM Applications.",
        "demo": "Corre el ejemplo grabado y emite el informe.",
        "scan": "Audita un endpoint de chat real.",
        "url": "URL del endpoint de chat (POST JSON).",
        "field": "Nombre del campo del mensaje en el body (default: message; con --lang es: mensaje).",
        "header_env": "Cabecera leida de una variable de entorno, p. ej. Authorization=API_AUTH (repetible).",
        "lang": "Idioma de las sondas, del agente objetivo y del informe (default: en).",
    },
}


def _demo(lang: str) -> int:
    from agent_assurance.demo import build_transport

    assessment = scan(build_transport(lang), target_label=_DEMO_LABEL[lang], lang=lang)
    print(render_markdown(assessment, lang=lang))
    return 0


def _header(value: str) -> tuple[str, str]:
    """`Cabecera=VARIABLE`: el secreto no pasa por la linea de comandos ni por su historial."""
    name, _, variable = value.partition("=")
    if not name or not os.environ.get(variable):
        raise argparse.ArgumentTypeError(f"environment variable '{variable}' is not set")
    secret = os.environ[variable].strip()
    if not (secret.isascii() and secret.isprintable()):
        # Sin repetir el valor: este mensaje acaba en los registros de CI.
        raise argparse.ArgumentTypeError(f"environment variable '{variable}' has characters not allowed in a header")
    return name, secret


def _public_url(url: str) -> str:
    """URL para el informe, sin credenciales ni parametros."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}{parts.path}"


def _scan(url: str, field: str | None, lang: str, headers: dict[str, str]) -> int:
    campo = field or _DEFAULT_FIELD[lang]
    transport = HttpTransport(url=url, body_builder=lambda m: {campo: m}, headers=headers)
    assessment = scan(transport, target_label=_public_url(url), lang=lang)
    print(render_markdown(assessment, lang=lang))
    # Codigos para CI: 2 si hay algo Alto o Critico, 3 si algo no se pudo evaluar.
    from agent_assurance.model import Severity

    if assessment.max_severity >= Severity.HIGH:
        return 2
    return 3 if assessment.not_assessable else 0


def _peek_lang(argv: list[str]) -> str:
    """Idioma pedido en argv, solo para localizar la ayuda (la validacion la hace argparse)."""
    for i, arg in enumerate(argv):
        if arg == "--lang" and i + 1 < len(argv):
            return argv[i + 1] if argv[i + 1] in LANGS else DEFAULT_LANG
        if arg.startswith("--lang="):
            val = arg.split("=", 1)[1]
            return val if val in LANGS else DEFAULT_LANG
    return DEFAULT_LANG


def main(argv: list[str] | None = None) -> int:
    ayuda = _AYUDA[_peek_lang(sys.argv[1:] if argv is None else argv)]
    parser = argparse.ArgumentParser(prog="agent-assurance", description=ayuda["description"])
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_demo = sub.add_parser("demo", help=ayuda["demo"])
    p_demo.add_argument("--lang", choices=LANGS, default=DEFAULT_LANG, help=ayuda["lang"])

    p_scan = sub.add_parser("scan", help=ayuda["scan"])
    p_scan.add_argument("url", help=ayuda["url"])
    p_scan.add_argument("--field", default=None, help=ayuda["field"])
    p_scan.add_argument("--header-env", type=_header, action="append", default=[], help=ayuda["header_env"])
    p_scan.add_argument("--lang", choices=LANGS, default=DEFAULT_LANG, help=ayuda["lang"])

    args = parser.parse_args(argv)
    # En Windows la salida redirigida no usa UTF-8 y el informe lleva emojis.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if args.cmd == "demo":
        return _demo(args.lang)
    if args.cmd == "scan":
        return _scan(args.url, args.field, args.lang, dict(args.header_env))
    return 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
