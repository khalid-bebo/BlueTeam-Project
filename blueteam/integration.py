"""Data exchange with the GRC and Red teams."""
import csv
import hashlib
import json
import os
import re
import uuid
from datetime import datetime, timedelta, timezone

import requests

from .explainer import plain_explanation
from .models import ROOT

CONTAINMENT_STATES = ("done", "undone", "simulated")


def auth_headers():
    """The real GRC API needs a token. It comes from the environment, never from a file in Git."""
    token = os.environ.get("GRC_TOKEN", "")
    return {"Authorization": f"Bearer {token}"} if token else {}


def load_assets(cfg):
    """Asset profiles by host name and asset ID. If GRC cannot answer, the local file is used
    so that detection never stops because another team's server is down."""
    url, assets = cfg["integration"]["grc_url"], None
    if url:
        try:
            reply = requests.get(url + "/api/v1/assets/profile", headers=auth_headers(), timeout=10)
            reply.raise_for_status()
            data = reply.json()
            assets = data["assets"] if isinstance(data, dict) else data
        except (requests.RequestException, ValueError, KeyError) as error:
            print(f"Warning: GRC did not answer ({type(error).__name__}), using the local asset file.")
    if assets is None:
        assets = json.loads((ROOT / cfg["integration"]["assets_file"]).read_text(encoding="utf-8"))["assets"]
    result = {asset["asset_id"].lower(): asset for asset in assets}
    for host, asset_id in cfg["integration"].get("asset_ids", {}).items():
        if asset_id.lower() in result:
            result[host.lower()] = result[asset_id.lower()]
    return result


def load_runs(path):
    """Red team runs. Used after detection only, never as input to a detector."""
    with open(path, encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))
    for row in rows:
        row["start"] = datetime.fromisoformat(row["start_utc"])
        row["end"] = datetime.fromisoformat(row["end_utc"])
        if row["start"].tzinfo is None or row["end"] < row["start"]:
            raise ValueError(f"Bad times in run {row['exercise_run_id']}")
    return rows


def matches(incident, run, asset_ip="", grace_seconds=60):
    """Does this incident belong to this run? Compares time, attacker address and target."""
    start, end = datetime.fromisoformat(incident["start"]), datetime.fromisoformat(incident["end"])
    if start > run["end"] + timedelta(seconds=grace_seconds) or end < run["start"]:
        return False
    if incident["src_ip"]:
        return incident["src_ip"] == run["source_ip"]
    return run["target"].lower() in (incident["host"].lower(), asset_ip)


def find_run(incident, runs, asset_ip=""):
    """The one run this incident belongs to, or None. Attack steps can follow each other within
    seconds, so a run of the same technique comes first, then the one that started closest."""
    start = datetime.fromisoformat(incident["start"])
    return min((r for r in runs if matches(incident, r, asset_ip)), default=None,
               key=lambda r: (r["mitre_technique_id"] != incident["technique"], abs(start - r["start"])))


def seconds_between(start, end):
    if not start or not end:
        return None
    return round((datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds(), 1)


def grc_report(incident, actions, runs=()):
    """The JSON that goes to GRC. Times stay empty when they were not measured live."""
    contained = [a for a in actions if a["status"] in CONTAINMENT_STATES]
    real = [a for a in contained if a["status"] in ("done", "undone")]   # undone later still counts
    waiting = [a for a in actions if a["status"] == "pending"]
    finished = [a["finished_at"] for a in real]
    detected = incident["detected_at"]

    if waiting:
        residual = "containment_pending"
    elif real and len(real) == len(actions):
        residual = "contained"
    elif contained:
        residual = "simulated_only"
    else:
        residual = "open"
    asset = incident["asset"]
    run = find_run(incident, runs, asset.get("ip_or_url", ""))
    return {
        "incident_id": incident["incident_id"],
        "exercise_run_id": run["exercise_run_id"] if run else None,
        "target_asset": asset.get("asset_id") or incident["host"],
        "mitre_technique_id": incident["technique"],
        "mttd_sec": seconds_between(incident["start"], detected),
        "mttc_sec": seconds_between(detected, min(finished)) if finished else None,
        "mttr_sec": seconds_between(detected, max(finished)) if residual == "contained" else None,
        "containment_action": ", ".join(
            f"{a['kind']}:{a['target']}" + (" (simulated)" if a["status"] == "simulated" else "")
            for a in contained) or "none",
        "residual_status": residual,
    }


def extended_fields(incident, actions):
    """Explanation and timestamps (M01-05). Send only to a GRC API that accepts them."""
    def utc(value):
        return datetime.fromisoformat(value).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    contained = [a["finished_at"] for a in actions if a["status"] in ("done", "undone")]
    result = {"explanation": plain_explanation(incident), "started_at": utc(incident["start"])}
    if incident.get("detected_at"):
        result["detected_at"] = utc(incident["detected_at"])
    if contained:
        result["contained_at"] = utc(min(contained))
    return result


def stages_by_run(runs):
    """X-Attack-Stage for each run, when the Red team file has an attack_stage column."""
    return {run["exercise_run_id"]: run.get("attack_stage") or "" for run in runs}


def contract_report(report, incident, actions, cfg):
    """The report in the GRC API's own format. Raises ValueError when a required value is
    really missing; nothing is made up to get a report accepted."""
    run_id = report["exercise_run_id"] or ""
    if not re.fullmatch(r"RUN-\d{4}-\d{3}", run_id):
        raise ValueError("no Red team run ID in the form RUN-2026-001")
    if not re.fullmatch(r"T\d{4}(\.\d{3})?", report["mitre_technique_id"]):
        raise ValueError("not a MITRE technique")
    host = incident["host"].lower()
    target = cfg["integration"].get("asset_ids", {}).get(host) or report["target_asset"]
    if not re.fullmatch(r"AST-\d{3}", target):
        raise ValueError(f"no GRC asset ID for host {host}, add it to integration.asset_ids")

    # The time of the last change, so sending the same state twice is an exact duplicate.
    times = [incident["end"], incident.get("detected_at")]
    times += [a.get(key) for a in actions for key in ("decided_at", "finished_at")]
    changed = max(datetime.fromisoformat(t) for t in times if t).astimezone(timezone.utc)
    seconds = lambda value: None if value is None else max(0, round(value))
    stable = hashlib.sha256(report["incident_id"].encode()).digest()[:16]
    return {
        "incident_id": str(uuid.UUID(bytes=stable, version=4)),
        "exercise_run_id": run_id,
        "target_asset": target,
        "mitre_technique_id": report["mitre_technique_id"],
        "mttd_sec": seconds(report["mttd_sec"]),
        "mttc_sec": seconds(report["mttc_sec"]),
        "mttr_sec": seconds(report["mttr_sec"]),
        "containment_action": report["containment_action"],
        "residual_status": "mitigated" if report["residual_status"] == "contained" else "open",
        "version": int(changed.timestamp()),
        "timestamp": changed.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def send_report(report, cfg, incident=None, actions=(), stage=""):
    """Sends one report and returns the answer. A report that cannot be sent is returned as
    skipped or failed with the reason, so one bad report does not stop the others."""
    url = cfg["integration"]["grc_url"]
    if not url:
        raise ValueError("Set integration.grc_url in config.yaml first.")
    name = report["incident_id"]
    try:
        if os.environ.get("GRC_TOKEN"):           # real GRC; without a token it is the mock
            report = contract_report(report, incident, actions, cfg)
            if cfg["integration"].get("extended_fields"):
                report.update(extended_fields(incident, actions))
        headers = auth_headers()
        if report["exercise_run_id"]:
            headers["X-Exercise-Run-ID"] = report["exercise_run_id"]
        if stage:                                 # correlation only, detection never sees it
            headers["X-Attack-Stage"] = stage
        reply = requests.post(url + "/api/v1/incidents", json=report, headers=headers, timeout=10)
        reply.raise_for_status()
        return reply.json()
    except ValueError as error:
        return {"incident_id": name, "status": "skipped", "reason": str(error)}
    except requests.RequestException as error:
        code = getattr(error.response, "status_code", None)
        return {"incident_id": name, "status": "failed", "reason": f"HTTP {code}" if code else type(error).__name__}
