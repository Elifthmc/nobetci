"""Tests for wazuh_client. No network: requests.request is replaced with fakes."""

from typing import Any

import pytest
import requests

from nobetci import wazuh_client as wc

SETTINGS = wc.Settings(url="https://indexer.test:9200", user="u", password="p", verify_ssl=False)

# Fake classic Wazuh 4.x alert (Sysmon process creation, LSASS dump style)
CLASSIC_HIT = {
    "_id": "abc123",
    "_source": {
        "timestamp": "2026-12-23T10:15:00.000+0000",
        "agent": {"name": "WIN-LAB01"},
        "rule": {
            "level": 12,
            "description": "Possible LSASS memory dump",
            "mitre": {
                "id": ["T1003.001"],
                "technique": ["LSASS Memory"],
                "tactic": ["Credential Access"],
            },
        },
        "data": {
            "win": {
                "eventdata": {
                    "commandLine": "rundll32.exe comsvcs.dll MiniDump 624 C:\\tmp\\x.dmp full",
                    "parentCommandLine": "powershell.exe",
                    "user": "LAB\\testuser",
                }
            }
        },
    },
}

# Fake ECS-style document (possible newer Wazuh "findings" format)
ECS_HIT = {
    "_id": "ecs-1",
    "_source": {
        "@timestamp": "2026-12-23T10:20:00Z",
        "agent": {"name": "WIN-LAB02"},
        "rule": {"level": "5", "title": "New user created"},
        "threat": {
            "technique": {"id": ["T1136.001"], "name": ["Local Account"]},
            "tactic": {"name": ["Persistence"]},
        },
        "process": {"command_line": "net user demo P@ss /add", "parent": {"command_line": "cmd.exe"}},
        "user": {"name": "admin"},
    },
}


# Fake Wazuh 5.0 findings, same structure as the real lab documents
V5_LSASS_HIT = {
    "_id": "v5-lsass",
    "_source": {
        "@timestamp": "2026-12-23T17:18:19.381Z",
        "host": {"name": "WIN-LAB01"},
        "wazuh": {
            "agent": {"name": "WIN-LAB01"},
            "rule": {
                "level": "high",
                "title": "Process memory dumped with comsvcs.dll MiniDump (Sysmon)",
                "mitre": {
                    "technique": {"id": ["T1003"], "name": ["OS Credential Dumping"]},
                    "subtechnique": {"id": ["T1003.001"], "name": ["LSASS Memory"]},
                    "tactic": {"id": ["TA0006"], "name": ["Credential Access"]},
                },
            },
        },
        # Sysmon RuleName tag: misleading, must not become the title
        "rule": {"name": "technique_id=T1083,technique_name=File and Directory Discovery"},
        "process": {
            "command_line": "rundll32.exe comsvcs.dll MiniDump 636 C:\\tmp\\x.dmp full",
            "parent": {"command_line": "powershell.exe"},
        },
        "user": {"name": "testuser"},
    },
}

V5_ACCOUNT_HIT = {
    "_id": "v5-account",
    "_source": {
        "@timestamp": "2026-12-22T12:49:16.335Z",
        "wazuh": {
            "agent": {"name": "WIN-LAB01"},
            "rule": {
                "level": "low",
                "title": "New user account created",
                "mitre": {
                    "technique": {"id": ["T1136"], "name": ["Create Account"]},
                    "subtechnique": {"id": ["T1136.001", "T1136.003"], "name": ["Local Account", "Cloud Account"]},
                    "tactic": {"id": ["TA0003"], "name": ["Persistence"]},
                },
            },
        },
        "event": {"code": "4720"},
        "user": {"name": "testuser", "target": {"name": "demo_account"}},
    },
}


class FakeResponse:
    def __init__(self, status: int = 200, payload: Any = None) -> None:
        self.status_code = status
        self.ok = 200 <= status < 300
        self._payload = payload

    def json(self) -> Any:
        return self._payload


def test_normalize_classic_alert() -> None:
    alert = wc.normalize_hit(CLASSIC_HIT)
    assert alert.id == "abc123"
    assert alert.host == "WIN-LAB01"
    assert alert.rule_level == 12
    assert alert.rule_title == "Possible LSASS memory dump"
    assert alert.attack_techniques[0].id == "T1003.001"
    assert alert.attack_techniques[0].name == "LSASS Memory"
    assert alert.attack_tactics == ["Credential Access"]
    assert "MiniDump" in alert.command_line
    assert alert.parent_command_line == "powershell.exe"
    assert alert.user == "LAB\\testuser"
    assert alert.raw == CLASSIC_HIT["_source"]  # full source kept for the validator


def test_normalize_ecs_alert() -> None:
    alert = wc.normalize_hit(ECS_HIT)
    assert alert.rule_level == 5  # string "5" converted to int
    assert alert.rule_title == "New user created"
    assert alert.attack_techniques[0].id == "T1136.001"
    assert alert.attack_tactics == ["Persistence"]
    assert alert.command_line == "net user demo P@ss /add"
    assert alert.parent_command_line == "cmd.exe"
    assert alert.user == "admin"


def test_normalize_v5_lsass_alert() -> None:
    alert = wc.normalize_hit(V5_LSASS_HIT)
    assert alert.rule_level == "high"
    assert alert.host == "WIN-LAB01"
    assert alert.rule_title.startswith("Process memory dumped")  # not the Sysmon rule.name
    assert [(t.id, t.name) for t in alert.attack_techniques] == [
        ("T1003", "OS Credential Dumping"),
        ("T1003.001", "LSASS Memory"),
    ]
    assert alert.attack_tactics == ["Credential Access"]
    assert "MiniDump" in alert.command_line
    assert alert.parent_command_line == "powershell.exe"
    assert alert.user == "testuser"


def test_normalize_v5_account_alert() -> None:
    alert = wc.normalize_hit(V5_ACCOUNT_HIT)
    assert alert.rule_level == "low"
    assert alert.rule_title == "New user account created"
    assert [t.id for t in alert.attack_techniques] == ["T1136", "T1136.001", "T1136.003"]
    assert alert.attack_tactics == ["Persistence"]


def test_duplicate_technique_ids_are_merged() -> None:
    source = {
        "timestamp": "2026-12-23T10:00:00Z",
        "rule": {"mitre": {"id": ["T1003.001"], "technique": ["LSASS Memory"]}},
        "threat": {"technique": {"id": ["T1003.001"], "name": ["LSASS Memory"]}},
    }
    alert = wc.normalize_hit({"_id": "d", "_source": source})
    assert [t.id for t in alert.attack_techniques] == ["T1003.001"]


@pytest.mark.parametrize(
    ("raw_level", "expected"),
    [(12, 12), ("5", 5), (" 7 ", 7), ("low", "low"), ("high", "high"), ("", None), (None, None)],
)
def test_parse_level(raw_level: Any, expected: Any) -> None:
    assert wc._parse_level(raw_level) == expected


def test_word_level_alert_is_not_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    word_hit = {
        "_id": "v5-1",
        "_source": {
            "@timestamp": "2026-12-23T10:30:00Z",
            "rule": {"level": "low", "title": "Account discovery"},
        },
    }
    monkeypatch.setattr(
        wc.requests, "request", lambda *a, **k: FakeResponse(200, {"hits": {"hits": [word_hit]}})
    )
    alerts = wc.fetch_recent_alerts(settings=SETTINGS, index="x")
    assert len(alerts) == 1
    assert alerts[0].rule_level == "low"
    assert "low" in wc.format_alert_line(alerts[0])


def test_normalize_minimal_alert_has_empty_optionals() -> None:
    alert = wc.normalize_hit({"_id": "m", "_source": {"timestamp": "2026-12-23T10:00:00Z"}})
    assert alert.attack_techniques == []
    assert alert.command_line is None
    assert alert.rule_level is None


def test_build_query_limit_sort_and_range() -> None:
    query = wc.build_query(limit=5, minutes=30)
    assert query["size"] == 5
    assert query["sort"][0]["timestamp"]["order"] == "desc"
    assert query["query"]["bool"]["should"][0]["range"]["timestamp"]["gte"] == "now-30m"


@pytest.mark.parametrize(
    ("indices", "expected"),
    [
        (["wazuh-alerts-4.x-2026.12.23", ".kibana"], "wazuh-alerts-*"),
        (["wazuh-findings-v5-windows"], "wazuh-findings-*"),
        ([".ds-wazuh-findings-default-000001"], "wazuh-findings*"),
    ],
)
def test_discover_alert_index(monkeypatch: pytest.MonkeyPatch, indices: list[str], expected: str) -> None:
    rows = [{"index": name, "docs.count": "1"} for name in indices]
    monkeypatch.setattr(wc.requests, "request", lambda *a, **k: FakeResponse(200, rows))
    assert wc.discover_alert_index(SETTINGS) == expected


def test_discover_alert_index_not_found(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wc.requests, "request", lambda *a, **k: FakeResponse(200, [{"index": ".kibana"}]))
    with pytest.raises(wc.WazuhClientError):
        wc.discover_alert_index(SETTINGS)


def test_fetch_recent_alerts_uses_timeout_and_returns_alerts(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []

    def fake_request(method: str, url: str, **kwargs: Any) -> FakeResponse:
        calls.append({"method": method, "url": url, **kwargs})
        return FakeResponse(200, {"hits": {"hits": [CLASSIC_HIT, ECS_HIT]}})

    monkeypatch.setattr(wc.requests, "request", fake_request)
    alerts = wc.fetch_recent_alerts(limit=2, minutes=60, settings=SETTINGS, index="wazuh-alerts-*")

    assert [a.id for a in alerts] == ["abc123", "ecs-1"]
    assert calls[0]["url"] == "https://indexer.test:9200/wazuh-alerts-*/_search"
    assert calls[0]["timeout"] == wc.DEFAULT_TIMEOUT
    assert calls[0]["verify"] is False


def test_fetch_skips_broken_hit(monkeypatch: pytest.MonkeyPatch) -> None:
    broken = {"_id": "bad", "_source": {}}  # no timestamp -> invalid
    monkeypatch.setattr(
        wc.requests, "request", lambda *a, **k: FakeResponse(200, {"hits": {"hits": [broken, CLASSIC_HIT]}})
    )
    alerts = wc.fetch_recent_alerts(settings=SETTINGS, index="x")
    assert [a.id for a in alerts] == ["abc123"]


def test_connection_error_is_wrapped(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a: Any, **k: Any) -> None:
        raise requests.exceptions.ConnectionError("refused")

    monkeypatch.setattr(wc.requests, "request", boom)
    with pytest.raises(wc.WazuhClientError, match="bağlanılamadı"):
        wc.fetch_recent_alerts(settings=SETTINGS, index="x")


def test_http_401_is_wrapped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wc.requests, "request", lambda *a, **k: FakeResponse(401))
    with pytest.raises(wc.WazuhClientError, match="401"):
        wc.fetch_recent_alerts(settings=SETTINGS, index="x")


def test_settings_password_not_in_repr() -> None:
    assert "p'" not in repr(SETTINGS) and "password" not in repr(SETTINGS)


def test_invalid_limit_rejected() -> None:
    with pytest.raises(ValueError):
        wc.fetch_recent_alerts(limit=0, settings=SETTINGS, index="x")
