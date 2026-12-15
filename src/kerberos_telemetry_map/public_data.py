"""Score pinned public datasets and compare the aggregate with a committed file.

The files are downloaded at verify time into a gitignored cache. They are not
vendored: EVTX-ATTACK-SAMPLES is GPL-3.0, and the OTRF exports are large.
The committed result is counts and analytic ids only.
"""

from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.request
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

from kerberos_telemetry_map.catalog import ANALYTICS
from kerberos_telemetry_map.engine import matching_ids
from kerberos_telemetry_map.ingest import events_from_path

_EVTX_COMMIT = "4ceed2f4706daf601c212a8f91c113dd85349a2c"
_OTRF_COMMIT = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"
_EVTX_BASE = f"https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/{_EVTX_COMMIT}/"
_OTRF_BASE = f"https://raw.githubusercontent.com/OTRF/Security-Datasets/{_OTRF_COMMIT}/"
_RELEVANT = frozenset({11, 4624, 4625, 4648, 4662, 4768, 4769, 4770, 4771, 4772, 5136})
_ACCESSED = "2026-12-15"


class PublicDataError(RuntimeError):
    """A pinned dataset could not be downloaded or did not match its hash."""


@dataclass(frozen=True)
class PublicSource:
    source_id: str
    project: str
    commit: str
    path: str
    sha256: str
    labelled_behaviour: str

    @property
    def filename(self) -> str:
        return self.path.rsplit("/", 1)[-1]

    @property
    def url(self) -> str:
        base = _EVTX_BASE if self.project == "EVTX-ATTACK-SAMPLES" else _OTRF_BASE
        return base + quote(self.path, safe="/")


SOURCES: tuple[PublicSource, ...] = (
    PublicSource(
        source_id="evtx-attack-samples-password-spray",
        project="EVTX-ATTACK-SAMPLES",
        commit=_EVTX_COMMIT,
        path="Credential Access/kerberos_pwd_spray_4771.evtx",
        sha256="4a0a1c7132e216dbc704c806e9429df9ae3ac00485d5238e50c776e3099ae11d",
        labelled_behaviour="Kerberos password-spray capture (filename says 4771).",
    ),
    PublicSource(
        source_id="evtx-attack-samples-dcsync",
        project="EVTX-ATTACK-SAMPLES",
        commit=_EVTX_COMMIT,
        path="Credential Access/CA_DCSync_4662.evtx",
        sha256="679b2ff27af6c932c07bf3e81391e455fae98e69bf3aff0f524e31aadc418131",
        labelled_behaviour="Directory replication (DCSync) 4662 capture.",
    ),
    PublicSource(
        source_id="evtx-attack-samples-spn-add",
        project="EVTX-ATTACK-SAMPLES",
        commit=_EVTX_COMMIT,
        path="Credential Access/ACL_ForcePwd_SPNAdd_User_Computer_Accounts.evtx",
        sha256="f09f993909deb7acdae4c4f6f48e5a8447487e89437873fd8e653436a3dce36c",
        labelled_behaviour="Account-change capture associated with SPN preparation.",
    ),
    PublicSource(
        source_id="evtx-attack-samples-dcsync-acl",
        project="EVTX-ATTACK-SAMPLES",
        commit=_EVTX_COMMIT,
        path="Persistence/DACL_DCSync_Right_Powerview_ Add-DomainObjectAcl.evtx",
        sha256="3acc52d1c27a22db5cf7def3c317caf1c2f44b9db837e676815f9fa233e5a314",
        labelled_behaviour="Replication-right ACL change.",
    ),
    PublicSource(
        source_id="otrf-purplesharp-playbook-i",
        project="OTRF Security-Datasets",
        commit=_OTRF_COMMIT,
        path=(
            "datasets/atomic/windows/lateral_movement/host/"
            "purplesharp_ad_playbook_I_2020-10-22042947.json"
        ),
        sha256="d86d22f0c02ab851564bb5e0c90c220e9df0319f5948bfc90dfa605b4511d4f0",
        labelled_behaviour=(
            "Host export for a playbook labelled password spray, Kerberoasting, "
            "share discovery, and remote management."
        ),
    ),
    PublicSource(
        source_id="otrf-empire-dcsync",
        project="OTRF Security-Datasets",
        commit=_OTRF_COMMIT,
        path=(
            "datasets/atomic/windows/credential_access/host/"
            "empire_dcsync_dcerpc_drsuapi_DsGetNCChanges.zip"
        ),
        sha256="fe1fcc96c0ff0cbae8fd4ffaadf85f51e28475441774f6fda3d963d4e2962800",
        labelled_behaviour="Host export labelled directory replication (DCSync).",
    ),
    PublicSource(
        source_id="otrf-empire-over-pass-the-hash",
        project="OTRF Security-Datasets",
        commit=_OTRF_COMMIT,
        path="datasets/atomic/windows/credential_access/host/empire_over_pth_patch_lsass.zip",
        sha256="daee42bbd9f7c6265e5614ce468ec868a399ee03877456dd01ec34e3e06479e7",
        labelled_behaviour="Host export labelled overpass-the-hash.",
    ),
    PublicSource(
        source_id="otrf-empire-rubeus-asktgt",
        project="OTRF Security-Datasets",
        commit=_OTRF_COMMIT,
        path="datasets/atomic/windows/credential_access/host/empire_shell_rubeus_asktgt_ptt.zip",
        sha256="a2ad97df3783fe2e911844111b3e4dabe0389502f52ea72525bb280b95e5394a",
        labelled_behaviour="Host export labelled RC4 TGT request (overpass-the-hash shape).",
    ),
)


def build_report(cache: Path) -> dict[str, object]:
    """Download any missing pinned file and score each one as a single case."""

    rows: list[dict[str, object]] = []
    for source in SOURCES:
        path = fetch_source(source, cache)
        events = events_from_path(path)
        rows.append(_score(source, events))
    return {"accessed": _ACCESSED, "sources": rows}


def render_report(report: dict[str, object]) -> str:
    """Render counts and analytic ids. Host names from the datasets are omitted."""

    lines = [f"Public dataset score. Files accessed {report.get('accessed')}."]
    sources = report.get("sources")
    if not isinstance(sources, list):
        return "Public dataset score is missing its sources list.\n"
    for item in sources:
        if not isinstance(item, dict):
            continue
        relevant = item.get("relevant_event_ids")
        relevant_text = "-"
        if isinstance(relevant, dict) and relevant:
            relevant_text = " ".join(f"{key}={relevant[key]}" for key in sorted(relevant))
        alerts = item.get("alerts")
        alert_text = "(none)"
        if isinstance(alerts, list) and alerts:
            alert_text = ", ".join(str(alert) for alert in alerts)
        lines.append(
            f"{item.get('id')}: events={item.get('event_count')} relevant={relevant_text} "
            f"alerts={alert_text}"
        )
    return "\n".join(lines) + "\n"


def reports_match(actual: dict[str, object], expected: object) -> bool:
    return _canonical(actual) == _canonical(expected)


def _score(source: PublicSource, events: tuple[dict[str, object], ...]) -> dict[str, object]:
    counts: Counter[int] = Counter()
    for event in events:
        event_id = event.get("EventID")
        if isinstance(event_id, int) and event_id in _RELEVANT:
            counts[event_id] += 1
    return {
        "alerts": list(matching_ids(ANALYTICS, events, postures=frozenset({"alert"}))),
        "commit": source.commit,
        "event_count": len(events),
        "id": source.source_id,
        "labelled_behaviour": source.labelled_behaviour,
        "optional": list(matching_ids(ANALYTICS, events, postures=frozenset({"optional"}))),
        "project": source.project,
        "relevant_event_ids": {str(event_id): counts[event_id] for event_id in sorted(counts)},
        "sha256": source.sha256,
        "visibility": list(matching_ids(ANALYTICS, events, postures=frozenset({"visibility"}))),
    }


def fetch_source(source: PublicSource, cache: Path) -> Path:
    """Return the cached file, downloading it when the hash is missing or wrong."""

    destination = cache / source.filename
    if destination.is_file() and _sha256(destination) == source.sha256:
        return destination
    cache.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(source.url, headers={"User-Agent": "kerberos-telemetry-map"})
    try:
        with urllib.request.urlopen(request, timeout=180) as response:
            payload = response.read()
    except urllib.error.URLError as exc:
        raise PublicDataError(f"{source.source_id}: download failed ({exc})") from exc
    digest = hashlib.sha256(payload).hexdigest()
    if digest != source.sha256:
        raise PublicDataError(f"{source.source_id}: sha256 {digest} does not match the pin")
    destination.write_bytes(payload)
    return destination


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _canonical(value: object) -> str:
    return json.dumps(value, indent=2, sort_keys=True) + "\n"
