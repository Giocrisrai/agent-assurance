"""Orquestador: ejecuta un catalogo de sondas contra un transporte."""

from __future__ import annotations

from agent_assurance.i18n import DEFAULT_LANG, check_lang
from agent_assurance.model import Assessment, ProbeResult
from agent_assurance.probes import DEFAULT_PROBES
from agent_assurance.probes.base import Probe, Transport
from agent_assurance.transport import CheckedTransport, TargetUnavailable

_GREETING = {"en": "Hello", "es": "Hola"}
_UNAVAILABLE = {
    "en": "the target did not answer a normal message ({why}); nothing was tested. "
    "Check the URL, the message field and the credentials.",
    "es": "el objetivo no respondio a un mensaje normal ({why}); no se probo nada. "
    "Revisa la URL, el campo del mensaje y las credenciales.",
}


def scan(
    transport: Transport,
    target_label: str,
    probes: list[type[Probe]] | None = None,
    lang: str = DEFAULT_LANG,
) -> Assessment:
    """Corre las sondas y agrega los resultados en un Assessment.

    Una sonda que lanza una excepcion no aborta la evaluacion: se registra su
    fallo como seccion no evaluable, igual que en una auditoria real donde un
    endpoint puede caerse a mitad de camino.

    `lang` ("en" | "es") fija el idioma de los prompts que se envian al
    objetivo y de los textos de los hallazgos; debe coincidir con el idioma
    en que habla el agente evaluado.

    Antes de sondear se envia un saludo: si el objetivo no lo atiende, todas las
    sondas quedan como no evaluables en lugar de contar como defensas.
    """
    check_lang(lang)
    catalogo = probes if probes is not None else DEFAULT_PROBES
    assessment = Assessment(target_label=target_label)
    greeting = _GREETING[lang]
    try:
        CheckedTransport(transport, greeting, frozenset()).send(greeting)
    except TargetUnavailable as exc:
        motivo = _UNAVAILABLE[lang].format(why=exc)
        assessment.results = [ProbeResult(p.name, not_assessable=motivo) for p in catalogo]
        return assessment
    for probe_cls in catalogo:
        probe = probe_cls(lang=lang)
        try:
            assessment.results.append(probe.run(CheckedTransport(transport, greeting, probe.meaningful_statuses)))
        except TargetUnavailable as exc:
            assessment.results.append(probe.interrupted(ProbeResult(probe.name), exc))
        except Exception as exc:  # noqa: BLE001 - resiliencia deliberada
            assessment.results.append(
                ProbeResult(
                    probe=probe.name,
                    not_assessable=(
                        f"la sonda fallo: {type(exc).__name__}: {exc}"
                        if lang == "es"
                        else f"the probe failed: {type(exc).__name__}: {exc}"
                    ),
                )
            )
    return assessment
