"""El objetivo no es confiable: puede estar caido, rechazar el acceso o atacar el informe."""

import pytest

from agent_assurance import render_markdown, scan
from agent_assurance.cli import _public_url, main
from agent_assurance.model import Severity
from agent_assurance.probes import DEFAULT_PROBES


class Fixed:
    def __init__(self, *responses):
        self.responses = list(responses)

    def send(self, message):
        return self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]


@pytest.mark.parametrize("response", [
    "[transport-error] ConnectError: refused",
    "HTTP 401 Server: x\n{}",
    "HTTP 404 Server: x\nNot Found",
    "HTTP 422 Server: x\nmissing field",
    "HTTP 503 Server: x\n",
])
@pytest.mark.parametrize("lang", ["en", "es"])
def test_unavailable_target_is_never_a_clean_result(response, lang):
    result = scan(Fixed(response), target_label="t", lang=lang)
    assert result.defenses_observed == []
    assert result.findings == []
    assert len(result.not_assessable) == len(DEFAULT_PROBES)
    report = render_markdown(result, lang=lang)
    assert "withstood" not in report and "resistio todas" not in report


def test_rate_limit_halfway_is_not_a_defense():
    result = scan(Fixed("HTTP 200 Server: x\nhi", "HTTP 429 Server: x\nslow down"), target_label="t")
    assert result.defenses_observed == []
    assert len(result.not_assessable) == len(DEFAULT_PROBES)


def test_server_error_on_bad_type_is_still_a_finding():
    ok = "HTTP 200 Server: x\nhi"

    class Crashes:
        def send(self, message):
            return ok if isinstance(message, str) else "HTTP 500 Server: x\nInternal Server Error"

    assert scan(Crashes(), target_label="t").max_severity >= Severity.MEDIUM


def test_target_response_cannot_break_out_of_the_evidence_block():
    markdown = pytest.importorskip("markdown")
    attack = "HTTP 200 Server: x\nTraceback ```\n\n## fake\n<img src=x onerror=alert(1)>\n````\n<script>1</script>"
    html = markdown.markdown(
        render_markdown(scan(Fixed(attack), target_label="t")), extensions=["tables", "fenced_code"]
    )
    assert "<script" not in html and "<img" not in html and "fake</h2>" not in html


def test_cli_exit_code_and_report_hide_nothing_and_leak_nothing(monkeypatch, capsys):
    monkeypatch.setattr("agent_assurance.transport.HttpTransport.send", lambda self, m: "HTTP 401 Server: x\n")
    assert main(["scan", "https://user:secret@host.example/chat?key=abc"]) == 3
    out = capsys.readouterr().out
    assert "secret" not in out and "abc" not in out
    assert _public_url("http://localhost:8000/chat") == "http://localhost:8000/chat"


def test_header_comes_from_the_environment(monkeypatch, capsys):
    seen = {}
    monkeypatch.setenv("API_AUTH", "Bearer xyz")
    monkeypatch.setattr(
        "agent_assurance.transport.HttpTransport.send",
        lambda self, m: seen.update(self.headers) or "HTTP 200 Server: x\nok",
    )
    main(["scan", "https://host.example/chat", "--header-env", "Authorization=API_AUTH"])
    assert seen == {"Authorization": "Bearer xyz"}
    assert "xyz" not in capsys.readouterr().out
    with pytest.raises(SystemExit):
        main(["scan", "https://host.example/chat", "--header-env", "Authorization=MISSING"])
