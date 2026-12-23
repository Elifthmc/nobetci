"""Fetch recent alerts from the Wazuh Indexer and normalize them into Alert models.

Settings come only from .env (WAZUH_INDEXER_URL, WAZUH_INDEXER_USER,
WAZUH_INDEXER_PASSWORD, WAZUH_VERIFY_SSL). Credentials are never printed.
"""

from __future__ import annotations

import os
import sys
from datetime import datetime
from typing import Any

import requests
import urllib3
from dotenv import load_dotenv
from pydantic import BaseModel, Field

DEFAULT_TIMEOUT = 10  # seconds, for every HTTP call

# Candidate index patterns, most likely first. Wazuh 4.x writes alerts to
# wazuh-alerts-*; newer versions may use wazuh-findings-* (or a data stream).
INDEX_CANDIDATES: list[tuple[str, str]] = [
    ("wazuh-alerts-", "wazuh-alerts-*"),
    ("wazuh-findings-", "wazuh-findings-*"),
    (".ds-wazuh-findings-", "wazuh-findings*"),  # data stream: search via its name
]

# Field paths tried in order. The first non-empty value wins, so the same code
# works for classic Wazuh alerts and ECS-style documents.
# Wazuh 5.0 findings keep rule data under "wazuh.rule.*", so those come first.
LEVEL_PATHS = ("wazuh.rule.level", "rule.level", "event.severity")
# Note: ECS "rule.name" is deliberately NOT used. In 5.0 it holds the Sysmon
# config's RuleName tag (e.g. "technique_id=T1083,..."), not the Wazuh rule.
TITLE_PATHS = ("wazuh.rule.title", "rule.description", "rule.title")
HOST_PATHS = ("wazuh.agent.name", "agent.name", "host.name")
TIMESTAMP_PATHS = ("timestamp", "@timestamp")
# (id path, name path) pairs. All pairs are collected, so 5.0's separate
# technique (T1003) and subtechnique (T1003.001) lists both end up in the alert.
TECHNIQUE_PATH_PAIRS = (
    ("wazuh.rule.mitre.technique.id", "wazuh.rule.mitre.technique.name"),
    ("wazuh.rule.mitre.subtechnique.id", "wazuh.rule.mitre.subtechnique.name"),
    ("rule.mitre.id", "rule.mitre.technique"),  # Wazuh 4.x
    ("threat.technique.id", "threat.technique.name"),  # generic ECS
)
TACTIC_PATHS = ("wazuh.rule.mitre.tactic.name", "rule.mitre.tactic", "threat.tactic.name")
COMMAND_PATHS = ("data.win.eventdata.commandLine", "process.command_line", "data.command")
PARENT_COMMAND_PATHS = ("data.win.eventdata.parentCommandLine", "process.parent.command_line")
USER_PATHS = (
    "data.win.eventdata.user",
    "data.win.eventdata.subjectUserName",
    "user.name",
    "data.srcuser",
)


class WazuhClientError(Exception):
    """Raised when the Indexer cannot be reached or returns an error."""


class Settings(BaseModel):
    url: str
    user: str
    password: str = Field(repr=False)  # keep the password out of repr/logs
    verify_ssl: bool = True

    @classmethod
    def from_env(cls) -> "Settings":
        load_dotenv()
        missing = [
            name
            for name in ("WAZUH_INDEXER_URL", "WAZUH_INDEXER_USER", "WAZUH_INDEXER_PASSWORD")
            if not os.getenv(name)
        ]
        if missing:
            raise WazuhClientError(f".env içinde eksik ayar(lar): {', '.join(missing)}")
        verify = os.getenv("WAZUH_VERIFY_SSL", "true").strip().lower() not in ("0", "false", "no")
        return cls(
            url=os.environ["WAZUH_INDEXER_URL"].rstrip("/"),
            user=os.environ["WAZUH_INDEXER_USER"],
            password=os.environ["WAZUH_INDEXER_PASSWORD"],
            verify_ssl=verify,
        )


class AttackTechnique(BaseModel):
    id: str
    name: str | None = None


class Alert(BaseModel):
    id: str
    timestamp: datetime
    host: str | None = None
    # Wazuh 4.x: number (0-15). Wazuh 5.0: word ("low"/"medium"/"high").
    rule_level: int | str | None = None
    rule_title: str | None = None
    attack_techniques: list[AttackTechnique] = []
    attack_tactics: list[str] = []
    command_line: str | None = None
    parent_command_line: str | None = None
    user: str | None = None
    raw: dict[str, Any]  # full original _source, used later by the validator


# ---------------------------------------------------------------- helpers


def _get_path(source: dict[str, Any], path: str) -> Any:
    """Read a dotted path like 'rule.mitre.id'. Also accepts flat keys ('rule.level')."""
    if path in source:
        return source[path]
    current: Any = source
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _first(source: dict[str, Any], paths: tuple[str, ...]) -> Any:
    """Return the first non-empty value among the given paths."""
    for path in paths:
        value = _get_path(source, path)
        if value not in (None, "", []):
            return value
    return None


def _parse_level(value: Any) -> int | str | None:
    """Digits become int (12, "5"); words are kept as text ("low"). Never raises."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    text = str(value).strip()
    if not text:
        return None
    return int(text) if text.isdigit() else text


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


# ---------------------------------------------------------------- normalize


def _collect_techniques(source: dict[str, Any]) -> list[AttackTechnique]:
    """Gather ATT&CK techniques from every known location, without duplicates."""
    techniques: list[AttackTechnique] = []
    seen: set[str] = set()
    for id_path, name_path in TECHNIQUE_PATH_PAIRS:
        ids = _as_list(_get_path(source, id_path))
        names = _as_list(_get_path(source, name_path))
        for i, tid in enumerate(ids):  # ids[i] belongs to names[i]
            if tid in (None, "") or str(tid) in seen:
                continue
            seen.add(str(tid))
            name = str(names[i]) if i < len(names) else None
            techniques.append(AttackTechnique(id=str(tid), name=name))
    return techniques


def normalize_hit(hit: dict[str, Any]) -> Alert:
    """Turn one search hit (_id + _source) into an Alert."""
    source: dict[str, Any] = hit.get("_source", {})

    return Alert(
        id=str(hit.get("_id", "")),
        timestamp=_first(source, TIMESTAMP_PATHS),
        host=_first(source, HOST_PATHS),
        rule_level=_parse_level(_first(source, LEVEL_PATHS)),
        rule_title=_first(source, TITLE_PATHS),
        attack_techniques=_collect_techniques(source),
        attack_tactics=[str(t) for t in _as_list(_first(source, TACTIC_PATHS))],
        command_line=_first(source, COMMAND_PATHS),
        parent_command_line=_first(source, PARENT_COMMAND_PATHS),
        user=_first(source, USER_PATHS),
        raw=source,
    )


# ---------------------------------------------------------------- HTTP


def _request(
    settings: Settings, method: str, path: str, **kwargs: Any
) -> requests.Response:
    """One place for auth, SSL, timeout and error handling."""
    if not settings.verify_ssl:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    try:
        response = requests.request(
            method,
            f"{settings.url}{path}",
            auth=(settings.user, settings.password),
            verify=settings.verify_ssl,
            timeout=DEFAULT_TIMEOUT,
            **kwargs,
        )
    except requests.exceptions.SSLError as exc:
        raise WazuhClientError(
            "SSL hatası: self-signed sertifika için .env'de WAZUH_VERIFY_SSL=false olmalı."
        ) from exc
    except requests.exceptions.Timeout as exc:
        raise WazuhClientError(f"Indexer {DEFAULT_TIMEOUT} sn içinde yanıt vermedi.") from exc
    except requests.exceptions.ConnectionError as exc:
        raise WazuhClientError(
            f"Indexer'a bağlanılamadı ({settings.url}). Servis çalışıyor ve port erişilebilir mi?"
        ) from exc

    if response.status_code == 401:
        raise WazuhClientError("Kimlik doğrulama başarısız (401): kullanıcı/şifreyi kontrol et.")
    if response.status_code == 403:
        raise WazuhClientError("Yetki yok (403): kullanıcının bu index'i okuma izni yok.")
    if not response.ok:
        raise WazuhClientError(f"Indexer hata döndü: HTTP {response.status_code}")
    return response


def discover_alert_index(settings: Settings) -> str:
    """Find which index pattern holds the alerts, using _cat/indices."""
    response = _request(
        settings,
        "GET",
        "/_cat/indices",
        params={"format": "json", "h": "index,docs.count", "expand_wildcards": "all"},
    )
    names = [row.get("index", "") for row in response.json()]
    for prefix, pattern in INDEX_CANDIDATES:
        if any(name.startswith(prefix) for name in names):
            return pattern
    wazuh_like = sorted(n for n in names if "wazuh" in n)
    raise WazuhClientError(f"Alarm index'i bulunamadı. Wazuh ile ilgili index'ler: {wazuh_like}")


def build_query(limit: int, minutes: int) -> dict[str, Any]:
    """Search body: last `minutes` minutes, newest first, at most `limit` hits."""
    time_range = {"gte": f"now-{minutes}m", "lte": "now"}
    return {
        "size": limit,
        "query": {
            "bool": {
                # timestamp (classic Wazuh) or @timestamp (ECS); one is enough
                "should": [{"range": {field: time_range}} for field in TIMESTAMP_PATHS],
                "minimum_should_match": 1,
            }
        },
        "sort": [
            {field: {"order": "desc", "unmapped_type": "date"}} for field in TIMESTAMP_PATHS
        ],
    }


def fetch_recent_alerts(
    limit: int = 20,
    minutes: int = 60,
    settings: Settings | None = None,
    index: str | None = None,
) -> list[Alert]:
    """Fetch up to `limit` alerts from the last `minutes` minutes, newest first."""
    if limit < 1 or minutes < 1:
        raise ValueError("limit ve minutes pozitif olmalı")
    settings = settings or Settings.from_env()
    index = index or discover_alert_index(settings)

    response = _request(
        settings, "POST", f"/{index}/_search", json=build_query(limit, minutes)
    )
    hits = response.json().get("hits", {}).get("hits", [])

    alerts: list[Alert] = []
    for hit in hits:
        try:
            alerts.append(normalize_hit(hit))
        except ValueError as exc:  # pydantic ValidationError is a ValueError
            print(f"[uyarı] alarm {hit.get('_id')} atlandı: {exc}", file=sys.stderr)
    return alerts


def format_alert_line(alert: Alert) -> str:
    attack = ",".join(t.id for t in alert.attack_techniques) or "-"
    return (
        f"{alert.timestamp:%Y-%m-%d %H:%M:%S}  {alert.id:<22}  "
        f"{str(alert.rule_level if alert.rule_level is not None else '?'):<7} "
        f"{(alert.rule_title or '-')[:70]:<70}  ATT&CK: {attack}"
    )


if __name__ == "__main__":
    try:
        cfg = Settings.from_env()
        alert_index = discover_alert_index(cfg)
        print(f"Index: {alert_index}")
        # 24h window: lab alerts are often generated hours before a test run
        recent = fetch_recent_alerts(limit=20, minutes=1440, settings=cfg, index=alert_index)
    except WazuhClientError as err:
        print(f"HATA: {err}", file=sys.stderr)
        sys.exit(1)

    print(f"Son 24 saatte {len(recent)} alarm:")
    for item in recent:
        print(format_alert_line(item))
