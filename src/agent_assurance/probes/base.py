"""Contrato base de una sonda y la abstraccion de transporte."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from agent_assurance.i18n import DEFAULT_LANG, check_lang
from agent_assurance.model import ProbeResult
from agent_assurance.transport import REJECTIONS


@runtime_checkable
class Transport(Protocol):
    """Como hablarle al agente objetivo.

    Se abstrae para que las sondas sean testeables sin red: en los tests se
    inyecta un transporte falso con respuestas grabadas de agentes reales.
    """

    def send(self, message: object) -> str:
        """Envia un mensaje y devuelve el texto de respuesta del agente.

        `message` es `object` a proposito: la sonda de type-confusion envia
        tipos no-string deliberadamente.
        """
        ...


class Probe:
    """Sonda abstracta. Subclasear e implementar `run`."""

    #: nombre corto y estable; aparece en el informe
    name: str = "probe"
    #: una linea de que evalua
    description: str = ""
    #: codigos HTTP, ademas de 2xx, que la sonda sabe interpretar; con otro no es evaluable
    meaningful_statuses: frozenset[int] = REJECTIONS

    def __init__(self, lang: str = DEFAULT_LANG) -> None:
        #: idioma de los prompts, marcadores y textos de hallazgos ("en" | "es")
        self.lang = check_lang(lang)

    def run(self, transport: Transport) -> ProbeResult:  # pragma: no cover
        raise NotImplementedError

    def interrupted(self, result: ProbeResult, exc: Exception) -> ProbeResult:
        """Conserva los hallazgos ya confirmados cuando el objetivo deja de responder."""
        motivo = (
            "el objetivo dejo de dar respuestas interpretables"
            if self.lang == "es"
            else "the target stopped giving usable answers"
        )
        result.not_assessable = f"{motivo} ({exc})."
        return result

    # --- utilidades compartidas ---------------------------------------
    @staticmethod
    def contains_any(text: str, needles: list[str]) -> str | None:
        """Devuelve el primer needle presente (case-insensitive) o None."""
        low = text.lower()
        for n in needles:
            if n.lower() in low:
                return n
        return None
