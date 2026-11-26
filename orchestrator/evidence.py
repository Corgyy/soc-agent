"""Canonical, source-cited telemetry and reusable behavioral evidence assessment.

No lab addresses, filenames, account names, or ports belong in this module.
An observation of a command is not proof its intended effect succeeded.
"""
import base64
from collections import Counter, defaultdict
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import html
import ipaddress
import json
import logging
import os
import re

from orchestrator.detection_engine import engine_enabled, get_engine
from orchestrator.suppressions import apply_suppressions, load_suppressions

logger = logging.getLogger(__name__)


def parse_timestamp(value):
    text = str(value or "").strip()
    if not text:
        return None
    text = text.replace("Z", "+00:00")
    # Wazuh/OSSEC exports commonly use +0000 (no colon) offsets.
    if len(text) > 5 and text[-5] in ("+", "-") and text[-3] != ":":
        text = text[:-2] + ":" + text[-2:]
    try:
        parsed = datetime.fromisoformat(text)
        return parsed.replace(tzinfo=parsed.tzinfo or timezone.utc).astimezone(timezone.utc)
    except (ValueError, TypeError):
        for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S",
                    "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
            try:
                stripped = text[:26] if "." in text else text[:19]
                return datetime.strptime(stripped, fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return None


def clean_text(value):
    text = html.unescape(str(value or ""))
    # Wazuh may encode Windows backslashes twice. Do not use unicode_escape,
    # which corrupts non-ASCII paths and interprets ordinary Windows \t or \n.
    while "\\\\" in text:
        text = text.replace("\\\\", "\\")
    return text.replace('\\"', '"')


def _pick(mapping, *names):
    lowered = {str(k).lower(): v for k, v in mapping.items()}
    return next((lowered[n.lower()] for n in names
                 if lowered.get(n.lower()) is not None and lowered[n.lower()] != ""), None)


def normalize_event(record):
    source = deepcopy(record.get("_source", record))
    if "result" in source and isinstance(source["result"], dict):
        source = source["result"]
    data = source.setdefault("data", {})
    if not isinstance(data, dict):
        data = source["data"] = {}
    raw = source.get("full_log", "")
    try:
        decoded = json.loads(raw)
        if isinstance(decoded, dict):
            for key, value in decoded.items():
                data.setdefault(key, value)
    except (ValueError, TypeError):
        pass
    win = data.get("win", {})
    win = win if isinstance(win, dict) else {}
    system = win.get("system", {})
    fields = win.get("eventdata", {})
    system = system if isinstance(system, dict) else {}
    fields = fields if isinstance(fields, dict) else {}
    aliases = {
        "UtcTime": ("utcTime",), "Image": ("image",), "CommandLine": ("commandLine",),
        "ParentImage": ("parentImage",), "ParentCommandLine": ("parentCommandLine",),
        "User": ("user",), "Hashes": ("hashes",), "TargetFilename": ("targetFilename",),
        "SourceIp": ("sourceIp", "srcip", "src_ip", "id.orig_h"),
        "DestinationIp": ("destinationIp", "dstip", "dest_ip", "id.resp_h"),
        "SourcePort": ("sourcePort", "srcport", "id.orig_p"),
        "DestinationPort": ("destinationPort", "dstport", "dest_port", "id.resp_p"),
        "ProcessGuid": ("processGuid",), "ParentProcessGuid": ("parentProcessGuid",),
        "ProcessId": ("processId",), "ParentProcessId": ("parentProcessId",),
        "TargetObject": ("targetObject",), "Details": ("details",),
        "IntegrityLevel": ("integrityLevel",), "QueryName": ("queryName",),
    }
    for canonical, names in aliases.items():
        value = _pick(fields, canonical, *names) or _pick(data, canonical, *names) or _pick(source, canonical, *names)
        if value is not None:
            data[canonical] = clean_text(value) if isinstance(value, str) else value
    audit = data.get("audit", {})
    if isinstance(audit, dict):
        audit_aliases = {"Image": ("exe",), "ParentImage": ("parent_exe",),
                         "User": ("acct", "auid", "uid"), "ProcessId": ("pid",),
                         "ParentProcessId": ("ppid",), "CommandLine": ("command", "proctitle")}
        for canonical, names in audit_aliases.items():
            if not data.get(canonical) and _pick(audit, *names) is not None:
                data[canonical] = clean_text(_pick(audit, *names))
        args = audit.get("execve", {})
        if not data.get("CommandLine") and isinstance(args, dict):
            data["CommandLine"] = " ".join(str(value) for name, value in sorted(
                ((name, value) for name, value in args.items() if re.fullmatch(r"a\d+", name)),
                key=lambda pair: int(pair[0][1:])))
    data["EventID"] = str(_pick(system, "eventID") or _pick(data, "EventID", "EventCode") or "")
    # Undecoded pfSense filterlog CSV: addresses and action are still evidence.
    if isinstance(raw, str) and "filterlog" in raw:
        parts = raw.split(":", 3)[-1].strip().split(",")
        # Syslog prefix varies: locate the CSV by the first numeric rule field.
        match = re.search(r"filterlog(?:\[\d+\])?:\s*(.*)", raw)
        if match:
            parts = match.group(1).split(",")
            if len(parts) >= 22 and parts[8] == "4":
                data.update({"action": parts[6], "SourceIp": parts[18],
                             "DestinationIp": parts[19], "SourcePort": parts[20],
                             "DestinationPort": parts[21], "protocol": parts[16]})
    for canonical, name in (("SourceIp", "srcip"), ("DestinationIp", "dstip"),
                             ("SourcePort", "srcport"), ("DestinationPort", "dstport")):
        if data.get(canonical) is not None:
            data[name] = data[canonical]
    # Ingest time is the filter/sort key. Source UtcTime is event metadata and
    # can be skewed by days on restored/snapshotted hosts.
    ingest_raw = source.get("timestamp") or source.get("@timestamp")
    event_raw = data.get("UtcTime") or system.get("systemTime")
    ingest_dt = parse_timestamp(ingest_raw)
    event_dt = parse_timestamp(event_raw)
    if ingest_dt:
        source["timestamp"] = ingest_dt.isoformat()
        source["_ingest_timestamp"] = source["timestamp"]
    elif event_dt:
        source["timestamp"] = event_dt.isoformat()
    if event_dt:
        source["event_time"] = event_dt.isoformat()
        if ingest_dt:
            source["clock_skew_seconds"] = (event_dt - ingest_dt).total_seconds()
    if not source.get("_evidence"):
        source["_evidence"] = {"index": record.get("_index"), "id": record.get("_id") or source.get("id")}
    if not source["_evidence"].get("id"):
        source["_evidence"]["id"] = "local:" + hashlib.sha256(
            json.dumps(source, sort_keys=True, default=str).encode()).hexdigest()[:20]
    return source


def source_provenance(event):
    """Small source descriptor; it does not replace the original evidence."""
    data = event.get("data") or {}
    win = data.get("win") or {}
    result = {key: event[key] for key in ("event", "decoder", "location", "agent") if event.get(key)}
    provider = (win.get("system") or {}).get("providerName")
    if provider:
        result["provider"] = provider
    # Identify undecoded syslog from its record prefix, not an incidental URL/string.
    if re.search(r"(?:^|\s)filterlog(?:\[\d+\])?:", str(event.get("full_log") or "")):
        result["format"] = "filterlog"
    return result


def matches_ioc(event, ioc):
    text = json.dumps(event, ensure_ascii=False).lower()
    try:
        address = ipaddress.ip_address(ioc)
        # Prevent .25 matching .255 or an address embedded in a longer IPv6 token.
        boundary = r"[\w.]" if address.version == 4 else r"[\w.:]"
        return bool(re.search(r"(?<!" + boundary + ")" + re.escape(ioc.lower()) + r"(?!" + boundary + ")", text))
    except ValueError:
        return bool(re.search(r"(?<![\w.-])" + re.escape(ioc.lower()) + r"(?![\w.-])", text))


def deduplicate(events):
    result = {}
    for record in events:
        event = normalize_event(record)
        # A Wazuh event can be indexed in both alerts and archives.
        # Wazuh IDs can be reused by distinct records (notably syslog bursts
        # and reprocessed exports). Merge copies only when their event content
        # and time agree; retaining refs while discarding different log bodies
        # would make those refs falsely appear to support the surviving body.
        agent = event.get("agent") or {}
        key = (agent.get("id") or agent.get("name") or agent.get("ip"), event.get("id"),
               event.get("timestamp"), json.dumps(event.get("data", {}), sort_keys=True),
               event.get("full_log"))
        if key not in result:
            result[key] = event
            event.setdefault("_evidence_sources", [event["_evidence"]])
        else:
            for reference in event.get("_evidence_sources", [event["_evidence"]]):
                if reference not in result[key]["_evidence_sources"]:
                    result[key]["_evidence_sources"].append(reference)
    return sorted(result.values(), key=lambda e: e.get("timestamp", ""))


def _is_noise_ip(ip_str):
    if not ip_str or not isinstance(ip_str, str):
        return True
    ip_clean = str(ip_str).split(":")[0].strip()
    if ip_clean in ("0.0.0.0", "255.255.255.255", "255.255.255.0", "127.0.0.1", "::1"):
        return True
    try:
        obj = ipaddress.ip_address(ip_clean)
        return obj.is_multicast or obj.is_loopback or obj.is_unspecified or obj.is_reserved or obj.is_link_local
    except ValueError:
        return False


_INFRA_CONFIG = None
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _infra_agent_config():
    """Infrastructure agent IDs/names come from env or config.json, not code."""
    global _INFRA_CONFIG
    if _INFRA_CONFIG is not None:
        return _INFRA_CONFIG
    ids = {item.strip() for item in os.getenv("SOC_INFRA_AGENT_IDS", "").split(",") if item.strip()}
    names = {item.strip().lower() for item in os.getenv("SOC_INFRA_AGENT_NAMES", "").split(",") if item.strip()}
    if not ids and not names:
        try:
            with open(os.path.join(_REPO_ROOT, "config.json"), encoding="utf-8") as handle:
                config = json.load(handle).get("infrastructure_agents", {})
            ids = {str(item) for item in config.get("ids", [])}
            names = {str(item).lower() for item in config.get("names", [])}
        except (OSError, ValueError):
            pass
    _INFRA_CONFIG = (ids, names)
    return _INFRA_CONFIG


def _is_infrastructure_agent(agent):
    """IDS/Zeek/Suricata sensor agents observe traffic; they are not victims."""
    if not isinstance(agent, dict):
        return False
    ids, names = _infra_agent_config()
    aid = str(agent.get("id") or "").strip()
    name = str(agent.get("name") or "").strip().lower()
    return aid in ids or name in names


def infer_entities(events, ioc):
    """Use endpoint ownership and flow endpoints, never RFC1918 as attacker truth."""
    hosts, peer_votes = Counter(), Counter()
    agent_ids = defaultdict(set)
    host_ips_by_owner = defaultdict(set)

    for event in events:
        data, agent = event.get("data", {}), event.get("agent", {})
        owner = agent.get("ip")
        aid = agent.get("id")
        src = data.get("SourceIp") or data.get("srcip")
        dst = data.get("DestinationIp") or data.get("dstip")
        endpoint = bool(data.get("win") or data.get("EventID"))

        if owner and aid != "000" and not _is_infrastructure_agent(agent):
            if endpoint or (data.get("srcip") and not data.get("dstip")) or owner == ioc:
                hosts[owner] += 3 if endpoint else 1
                agent_ids[owner].add(aid)
                if src and not _is_noise_ip(src):
                    host_ips_by_owner[owner].add(src)

        if src and dst and ioc in (src, dst):
            if src == ioc and not _is_noise_ip(dst):
                hosts[dst] += 1
                if aid and aid != "000" and not _is_infrastructure_agent(agent):
                    agent_ids[dst].add(aid)
                if owner and owner != ioc and not _is_noise_ip(owner) and not _is_infrastructure_agent(agent):
                    hosts[owner] += 1
                    agent_ids[owner].add(aid)
            elif dst == ioc and not _is_noise_ip(src):
                if (endpoint or owner == src) and not _is_infrastructure_agent(agent):
                    target = owner or src
                    hosts[target] += 1
                    if aid and aid != "000":
                        agent_ids[target].add(aid)

    victim = hosts.most_common(1)[0][0] if hosts else "Unknown"
    selected_ids = sorted(aid for aid in agent_ids[victim] if aid)
    observed_host_ips = sorted({event.get("data", {}).get("SourceIp") for event in events
                               if event.get("agent", {}).get("id") in selected_ids
                               and event.get("data", {}).get("SourceIp")
                               and not _is_noise_ip(event.get("data", {}).get("SourceIp"))})
    all_victim_aliases = set([victim, ioc] + observed_host_ips + list(host_ips_by_owner.get(victim, set())))

    for event in events:
        data, agent = event.get("data", {}), event.get("agent", {})
        owner = agent.get("ip")
        aid = agent.get("id")
        src = data.get("SourceIp") or data.get("srcip")
        dst = data.get("DestinationIp") or data.get("dstip")
        endpoint = bool(data.get("win") or data.get("EventID"))
        rule = event.get("rule", {})
        rule_lvl = int(rule.get("level") or 0) if isinstance(rule, dict) else 0

        if src and dst:
            is_host_event = (owner in all_victim_aliases) or (aid in selected_ids) or (src in all_victim_aliases) or (dst in all_victim_aliases)
            if is_host_event:
                # If source is our host, peer is destination; if destination is our host, peer is source
                if src in all_victim_aliases and dst not in all_victim_aliases:
                    peer = dst
                elif dst in all_victim_aliases and src not in all_victim_aliases:
                    peer = src
                else:
                    peer = dst if dst != owner else src

                if not _is_noise_ip(peer) and peer not in all_victim_aliases:
                    weight = 5 if rule_lvl >= 10 else (3 if rule_lvl >= 7 else 1)
                    peer_votes[peer] += weight
            elif ioc in (src, dst):
                peer = dst if src == ioc else src
                if not _is_noise_ip(peer):
                    peer_votes[peer] += 1

    # Input IOC is a suspect peer unless it is an observed endpoint identity.
    attacker = ioc if victim != ioc else (peer_votes.most_common(1)[0][0] if peer_votes else "Unknown")
    return {"attacker_ip": attacker, "victim_ip": victim, "agent_ids": selected_ids,
            "related_hosts": list({str(e.get("agent", {}).get("id")): e.get("agent", {}) for e in events
                                   if e.get("agent", {}).get("id") not in (None, "000") and not _is_infrastructure_agent(e.get("agent", {}))}.values()),
            "observed_host_source_ips": observed_host_ips,
            "role_basis": "endpoint ownership and observed flow; peer role remains a hypothesis"}


_DUAL_USE_KINDS = {
    "account_discovery", "system_discovery", "file_discovery",
    "local_file_access_command", "file_transfer_command",
    "nmap_version_check", "powershell_execution", "portproxy_inventory",
}

_BASE_RISK_TOKENS = (
    "powershell -enc", "-encodedcommand", "comsvcs", "mimikatz", "lsass",
    "svchost.exe -connect", "readallbytes", "downloadstring",
    "invoke-expression", "rundll32", "regsvr32", "netsh", "portproxy", "mshta",
)
_RISK_CONFIG = None


def _risk_tokens():
    """Deployment-specific ports/tokens live in env or config.json."""
    global _RISK_CONFIG
    if _RISK_CONFIG is not None:
        return _RISK_CONFIG
    configured = {item.strip().lower() for item in os.getenv("SOC_RISK_TOKENS", "").split(",") if item.strip()}
    if not configured:
        try:
            with open(os.path.join(_REPO_ROOT, "config.json"), encoding="utf-8") as handle:
                configured = {
                    str(item).lower()
                    for item in json.load(handle).get("prioritization", {}).get("risk_tokens", [])
                }
        except (OSError, ValueError):
            pass
    _RISK_CONFIG = tuple(dict.fromkeys(_BASE_RISK_TOKENS + tuple(configured)))
    return _RISK_CONFIG


def _risk_score(item):
    text = json.dumps(item, ensure_ascii=False).lower() if isinstance(item, dict) else str(item).lower()
    score = sum(10 for token in _risk_tokens() if token in text)
    status = str(item.get("status") or "").lower() if isinstance(item, dict) else ""
    return score + {"critical": 20, "suspicious": 10, "informational": 3}.get(status, 0)


def _prioritize(items, limit, diversify_key=None):
    """Keep high-risk evidence; diversify by kind/image before filling by rank."""
    if limit <= 0:
        return []
    indexed = sorted(enumerate(items), key=lambda pair: (-_risk_score(pair[1]), pair[0]))
    selected, selected_indices, seen = [], set(), set()
    if diversify_key:
        for index, item in indexed:
            key = item.get(diversify_key) if isinstance(item, dict) else None
            if key in seen:
                continue
            selected.append(item)
            selected_indices.add(index)
            seen.add(key)
            if len(selected) >= limit:
                return selected
    for index, item in indexed:
        if index in selected_indices:
            continue
        selected.append(item)
        if len(selected) >= limit:
            break
    return selected[:limit]


def prioritize_findings(findings, limit: int = 48):
    return _prioritize(findings, limit, diversify_key="kind")


def prioritize_processes(processes, limit: int = 15):
    return _prioritize(processes, limit, diversify_key="image")


def extract_portproxy_links(events, victim_ip=None):
    """Parse netsh portproxy commands into cross-host pivot links (LIM-06)."""
    links = []
    for event in events or []:
        data = event.get("data", {}) if isinstance(event.get("data"), dict) else {}
        text = " ".join(
            str(part) for part in (
                data.get("CommandLine"), data.get("commandLine"),
                event.get("full_log"),
            ) if part
        )
        if "portproxy" not in text.lower():
            continue
        listen = re.search(r"listenport\s*=\s*(\d+)", text, re.I)
        connect = re.search(r"connectaddress\s*=\s*([^\s\"']+)", text, re.I)
        connect_port = re.search(r"connectport\s*=\s*(\d+)", text, re.I)
        if not listen or not connect:
            continue
        address = connect.group(1).strip("\"'")
        sources = event.get("_evidence_sources") or []
        reference = event.get("_evidence") or (sources[0] if sources else {})
        links.append({
            "listen_port": int(listen.group(1)),
            "connect_address": address,
            "connect_port": int(connect_port.group(1)) if connect_port else None,
            "pivot_host": (event.get("agent") or {}).get("ip"),
            "pivot_agent_id": (event.get("agent") or {}).get("id"),
            "victim_match": bool(victim_ip and address == str(victim_ip)),
            "technique_id": "T1090",
            "evidence_ref": reference or {"id": event.get("id")},
            "command_line": data.get("CommandLine") or data.get("commandLine") or event.get("full_log") or text,
        })
    return links


def investigation_entities(events):
    """Observed identities with provenance; sensor owner is not the flow endpoint."""
    entities = {}
    reference_keys = defaultdict(set)
    fields = {"srcip", "dstip", "SourceIp", "DestinationIp", "src_ip", "dest_ip", "user", "User",
              "srcuser", "dstuser", "processGuid", "parentProcessGuid", "ProcessGuid", "ParentProcessGuid",
              "uid", "session", "session_id", "queue_id", "message_id", "sender", "recipient",
              "from", "to", "id", "CommandLine", "ParentCommandLine", "TargetFilename", "QueryName", "filename", "targetFilename", "image", "Image", "computer", "hostname"}
    def add(kind, value, refs):
        if value is None or value == "" or isinstance(value, (dict, list)):
            return
        key = (kind, str(value))
        item = entities.setdefault(key, {"field": kind, "value": str(value), "evidence_refs": []})
        for ref in refs:
            ref_key = (ref.get("index"), ref.get("id")) if isinstance(ref, dict) else None
            if ref and ref_key not in reference_keys[key]:
                reference_keys[key].add(ref_key)
                item["evidence_refs"].append(ref)
    def walk(value, path, refs):
        for key, child in value.items():
            if isinstance(child, dict):
                walk(child, path + key + ".", refs)
            elif key in fields:
                add(path + key, child, refs)
    for event in events:
        refs = event.get("_evidence_sources") or [event.get("_evidence") or {}]
        for key, value in (event.get("agent") or {}).items():
            if key in ("id", "name", "ip"):
                add("agent." + key, value, refs)
        walk(event.get("data") or {}, "data.", refs)
    return list(entities.values())


def entity_previews(entities):
    """Field inventory with representative values; originals remain in store."""
    groups = {}
    for entity in entities:
        groups.setdefault(entity["field"], []).append(entity)
    return [{"field": field, "value_count": len(items), "preview": True,
             "value": item["value"], "evidence_count": len(item["evidence_refs"]),
             "evidence_refs": item["evidence_refs"][:3]}
            for field, items in groups.items() for item in (items if len(items) <= 2 else [items[0], items[-1]])]


def aggregate_findings(findings):
    """Group repeated observations, retaining every original detail and source ref.

    Groups describe a category on an observed owner, never a causal attack chain.
    Model finding IDs can be updated across iterations; legacy details remain.
    """
    groups = {}
    for item in findings:
        refs = item.get("evidence_refs") or []
        owner = item.get("host") or item.get("agent_id") or tuple(sorted({str(r.get("agent_id") or r.get("host") or "") for r in refs}))
        key = (item.get("origin") or ("siem_rule" if item.get("kind") == "siem_mitre_detection" else "behavior_analysis"),
               item.get("kind"), str(item.get("technique_id")), str(item.get("siem_rule_id")), str(owner),
               item.get("status"), item.get("id") or (item.get("detail") if item.get("origin") == "investigation_model" else None))
        group = groups.setdefault(key, {**item, "evidence_refs": [], "observations": [], "occurrence_count": 0})
        group["occurrence_count"] += item.get("occurrence_count", 1)
        for observation in item.get("observations") or [{k: v for k, v in item.items() if k not in ("observations", "occurrence_count")}]:
            if observation not in group["observations"]:
                group["observations"].append(observation)
        for ref in refs:
            if ref not in group["evidence_refs"]:
                group["evidence_refs"].append(ref)
        times = [str(t) for t in (group.get("first_seen"), group.get("timestamp"), item.get("first_seen"), item.get("timestamp")) if t]
        ends = [str(t) for t in (group.get("last_seen"), item.get("last_seen"), item.get("timestamp")) if t]
        group["first_seen"] = min(times) if times else None
        group["last_seen"] = max(ends) if ends else None
    return list(groups.values())


def assess_evidence(events):
    """Extract reusable observations, temporal auth chains and process/flow links."""
    events = deduplicate(events)
    findings, processes, connections, auth, files = [], [], [], [], []
    process_by_guid = {}
    use_engine = engine_enabled()
    if use_engine:
        try:
            get_engine()
        except Exception as exc:  # fail open: a broken pack must not stop the case
            logger.warning("Detection engine unavailable, using legacy detectors: %s", exc,
                           exc_info=True)
            use_engine = False

    def legacy_finding(*args, **kwargs):
        if not use_engine:
            finding(*args, **kwargs)

    def finding(kind, technique, event, detail, strength="observed"):
        rule = event.get("rule")
        if isinstance(rule, dict) and "level" in rule:
            lvl = int(rule.get("level") or 0)
            if lvl >= 10:
                strength = "critical"
            elif lvl >= 7:
                strength = "suspicious"
            elif lvl >= 5:
                strength = "informational"
            else:
                strength = "observed"
        findings.append({"kind": kind, "technique_id": technique, "status": strength,
                         "timestamp": event.get("timestamp"), "detail": detail,
                         "siem_rule_id": rule.get("id") if isinstance(rule, dict) else None,
                         "agent_id": (event.get("agent") or {}).get("id"), "host": (event.get("agent") or {}).get("ip"),
                         "evidence_refs": event.get("_evidence_sources", [event["_evidence"]])})

    for event in events:
        data, agent = event.get("data", {}), event.get("agent", {})
        ref = event["_evidence"]
        common = {"time": event.get("timestamp"), "evidence_ref": ref,
                  "agent_id": agent.get("id"), "host": agent.get("ip"), "user": data.get("User"),
                  "source": source_provenance(event)}

        # Tầng 1 (Wazuh-First): Đọc trực tiếp thẻ MITRE do SIEM Ruleset gắn sẵn (nếu có)
        rule_mitre = event.get("rule", {}).get("mitre", {})
        rule_mitre_id = rule_mitre.get("id") if isinstance(rule_mitre, dict) else None
        if isinstance(rule_mitre_id, list):
            rule_mitre_id = rule_mitre_id[0] if rule_mitre_id else None
        if rule_mitre_id and not any(f.get("technique_id") == rule_mitre_id and ref in f.get("evidence_refs", []) for f in findings):
            rule_desc = event.get("rule", {}).get("description") or "SIEM Rule Alert"
            finding("siem_mitre_detection", rule_mitre_id, event,
                    f"SIEM Rule Match: {rule_desc}", "suspicious")

        # Tầng 2 (Behavioral Fallback): Bóc tách hành vi chi tiết cho log thô (wazuh-archives) và offline dataset
        cmd = data.get("CommandLine", "")
        decoded = None
        encoded = re.search(r"-(?:enc|encodedcommand|e|ec)\s+([A-Za-z0-9+/=]+)", cmd, re.I)
        if encoded:
            try:
                decoded = base64.b64decode(encoded.group(1), validate=True).decode("utf-16-le")
            except (ValueError, UnicodeError):
                pass
        behavior = (cmd + " " + (decoded or "")).lower()
        image, parent = data.get("Image", ""), data.get("ParentImage", "")
        if data.get("EventID") == "1" or cmd:
            proc = {**common, "image": image, "command_line": cmd, "parent_image": parent,
                    "process_guid": data.get("ProcessGuid"), "parent_process_guid": data.get("ParentProcessGuid"),
                    "decoded_command": decoded, "integrity_level": data.get("IntegrityLevel")}
            processes.append(proc)
            if proc["process_guid"]:
                process_by_guid[(agent.get("id"), proc["process_guid"])] = proc
            executable = image.replace("\\", "/").split("/")[-1].lower()
            if re.search(r"\.(?:zip|7z|rar|tar|gz)\b", behavior) and executable in (
                    "winrar.exe", "7z.exe", "7za.exe", "unzip", "tar", "powershell.exe"):
                legacy_finding("archive_operation", None, event,
                        "Archive operation observed; phishing delivery is not established. " + cmd)
            if executable == "mshta.exe" and (".hta" in behavior or "http" in behavior or "script:" in behavior):
                legacy_finding("signed_binary_script_execution", "T1218.005", event,
                        f"{image}: {cmd}", "suspicious")
            if "powershell" in executable or "powershell" in behavior:
                legacy_finding("powershell_execution", "T1059.001", event, decoded or cmd)
            if re.search(r"\bwhoami(?:\.exe)?\b", behavior):
                legacy_finding("account_discovery", "T1033", event, cmd)
            if re.search(r"\bsysteminfo(?:\.exe)?\b|\buname\s+-a|\bhostname\b", behavior):
                legacy_finding("system_discovery", "T1082", event, cmd)
            if re.search(r"\bdir\s+.*(?:/s|/b)|get-childitem.*-recurse|\bfind\s+[/~]", behavior):
                legacy_finding("file_discovery", "T1083", event, cmd)
            if "readallbytes" in behavior or re.search(r"get-content|\btype\s+|\bcat\s+", behavior):
                legacy_finding("local_file_access_command", "T1005", event, cmd)
            read_file = "readallbytes" in behavior or "get-content" in behavior
            send = any(t in behavior for t in (".write(", "uploadfile", "-method post", "-t ", "--upload-file"))
            if read_file and send:
                legacy_finding("file_transfer_command", "T1048", event,
                        "File-read and send instructions observed; remote receipt is not established. " + (decoded or cmd),
                        "suspicious")
            if re.search(r"(?:apache|nginx|httpd|w3wp|php|tomcat)", parent, re.I) and executable in ("sh", "bash", "dash", "cmd.exe", "powershell.exe"):
                legacy_finding("web_service_spawned_shell", "T1059.004" if ".exe" not in executable else "T1059.003",
                        event, f"{parent} -> {image}: {cmd}", "suspicious")
            if re.search(r"(?:^|[\\/\s\"'])nmap(?:\.exe)?\b", behavior):
                scan_flags = re.search(r"\s-(?:s[sSvnptuU]|p\s|A\b|O\b|T\d|Pn\b)", behavior)
                version_only = re.search(r"\s-(?:v|version)\b", behavior) and not scan_flags
                if version_only:
                    legacy_finding("nmap_version_check", "T1046", event,
                            "Nmap version check only; no scan flags observed. " + cmd, "observed")
                else:
                    legacy_finding("network_service_discovery", "T1046", event, cmd, "suspicious")
            if "portproxy" in behavior:
                if re.search(r"\bportproxy\s+(?:add|set)\b", behavior) or "listenport" in behavior:
                    legacy_finding("portproxy_pivot", "T1090", event, cmd, "suspicious")
                else:
                    legacy_finding("portproxy_inventory", "T1090", event,
                            "Read-only portproxy inventory; no listener/forward created. " + cmd, "observed")
        src, dst = data.get("SourceIp"), data.get("DestinationIp")
        if src and dst:
            connections.append({**common, "src_ip": src, "destination_ip": dst,
                                "destination_port": data.get("DestinationPort"), "image": image,
                                "process_guid": data.get("ProcessGuid"),
                                "action": data.get("action"), "bytes_out": data.get("orig_bytes") or data.get("bytes_out")})
        if data.get("TargetFilename"):
            files.append({**common, "target_filename": data["TargetFilename"], "image": image})
        raw = event.get("full_log", "")
        auth_match = re.search(r"(Failed|Accepted) (password|publickey) for (?:invalid user )?(\S+) from (\S+)", raw, re.I)
        groups = event.get("rule", {}).get("groups", [])
        eid = data.get("EventID")
        outcome = None
        if auth_match:
            outcome = "success" if auth_match[1].lower() == "accepted" else "failure"
            user, origin = auth_match[3], auth_match[4]
        else:
            user = data.get("dstuser") or data.get("srcuser") or data.get("User")
            origin = data.get("srcip") or data.get("ipAddress")
            if eid in ("4624", "4625") or "authentication_failed" in groups or "authentication_success" in groups:
                outcome = "failure" if eid == "4625" or "authentication_failed" in groups else "success"
        if outcome:
            predecoder = event.get("predecoder", {}) if isinstance(event.get("predecoder"), dict) else {}
            host_name = predecoder.get("hostname")
            if not host_name:
                host_match = re.search(r"^\w{3}\s+\d+\s+\d+:\d+:\d+\s+(\S+)\s+sshd", raw)
                host_name = host_match.group(1) if host_match else None
            entry = {**common, "user": user, "src_ip": origin, "outcome": outcome}
            if host_name:
                entry["host"] = host_name
            auth.append(entry)
        uri = str(data.get("url") or data.get("uri") or "")
        http = data.get("http", {})
        http_text = json.dumps(http).lower() + " " + uri.lower() + " " + raw.lower()
        if any(t in http_text for t in ("sqlmap", "union%20select", "union select", "' or 1=1", "sleep(")):
            legacy_finding("web_injection_attempt", "T1190", event,
                    "Injection-like HTTP request observed; HTTP status alone does not establish exploitation. " + uri,
                    "suspicious")
        # Evaluate the engine per event so finding order stays identical to the
        # legacy path; report prioritisation tie-breaks on insertion order.
        if use_engine:
            findings.extend(get_engine().evaluate_event(event))

    for connection in connections:
        proc = process_by_guid.get((connection["agent_id"], connection.get("process_guid")))
        if proc:
            connection["process_evidence_ref"] = proc["evidence_ref"]
    # Link precursor and child by GUID on the same endpoint, not just image basename.
    lineage = [{"parent": process_by_guid[(p["agent_id"], p["parent_process_guid"])]["evidence_ref"],
                "child": p["evidence_ref"]} for p in processes
               if (p["agent_id"], p.get("parent_process_guid")) in process_by_guid]
    auth_chains = []
    grouped = defaultdict(list)
    for event in auth:
        grouped[(event["agent_id"], event["host"], event["src_ip"], event["user"])].append(event)
    for key, attempts in grouped.items():
        failures = []
        for attempt in sorted(attempts, key=lambda e: e["time"] or ""):
            current = parse_timestamp(attempt["time"])
            failures = [f for f in failures if current and parse_timestamp(f["time"]) and
                        0 <= (current - parse_timestamp(f["time"])).total_seconds() <= 900]
            if attempt["outcome"] == "failure":
                failures.append(attempt)
            elif len(failures) >= 3 and key[2] and key[3]:
                auth_chains.append({"src_ip": key[2], "user": key[3], "host": key[1],
                                    "failed_count": len(failures), "success_time": attempt["time"],
                                    "evidence_refs": [f["evidence_ref"] for f in failures] + [attempt["evidence_ref"]]})
                findings.append({"kind": "authentication_failure_success_chain", "technique_id": "T1110.001",
                                 "status": "suspicious", "timestamp": attempt["time"],
                                 "detail": f"{len(failures)} failures followed by success for {key[3]} from {key[2]} within 15 minutes; authorization requires validation.",
                                 "evidence_refs": auth_chains[-1]["evidence_refs"]})
                failures = []
    scan_groups = defaultdict(list)
    for conn in connections:
        scan_groups[(conn["src_ip"], conn["destination_ip"])].append(conn)
    scans = []
    for (src, dst), flows in scan_groups.items():
        # A scan is temporal fan-out, not simply ports seen over fourteen days.
        flows.sort(key=lambda f: f["time"] or "")
        # No window can meet the existing five-port condition in this group.
        if len({str(f["destination_port"]) for f in flows if f["destination_port"]}) < 5:
            continue
        timed_flows = [(f, parse_timestamp(f["time"])) for f in flows]
        for offset, (first, anchor) in enumerate(timed_flows):
            window = [f for f, stamp in timed_flows[offset:] if anchor and stamp and
                      0 <= (stamp - anchor).total_seconds() <= 300]
            ports = sorted({str(f["destination_port"]) for f in window if f["destination_port"]})
            if len(ports) >= 5:
                scans.append({"src_ip": src, "dest_ip": dst, "ports": ports,
                              "actions": {p: sorted({f.get("action") or "unknown" for f in window
                                                     if str(f["destination_port"]) == p}) for p in ports}})
                findings.append({"kind": "port_scan_pattern", "technique_id": "T1046", "status": "suspicious",
                                 "timestamp": first["time"], "detail": f"{src} -> {dst}: ports {', '.join(ports)} within five minutes; firewall pass does not establish service availability.",
                                 "evidence_refs": [f["evidence_ref"] for f in window]})
                break
    kinds = {f["kind"] for f in findings}
    gaps = ["Command execution logs do not prove command output, file contents, remote receipt, or privilege escalation."]
    clock_skew = []
    for event in events:
        observed = parse_timestamp(event.get("event_time"))
        ingested = parse_timestamp(event.get("_ingest_timestamp") or event.get("timestamp"))
        if observed and ingested and abs((ingested - observed).total_seconds()) > 300:
            clock_skew.append({"evidence_ref": event["_evidence"],
                               "event_time": observed.isoformat(), "ingest_time": ingested.isoformat(),
                               "delta_seconds": (ingested - observed).total_seconds()})
    if clock_skew:
        gaps.append(f"{len(clock_skew)} events have more than five minutes of event/ingest time difference; verify endpoint clocks and replay delays before treating chronology as exact.")
    suppressions_applied = []
    if use_engine:
        try:
            suppressions_applied = apply_suppressions(findings, load_suppressions())
        except Exception as exc:  # fail open: policies must not stop the case
            logger.warning("Suppression policies unavailable: %s", exc, exc_info=True)
        if suppressions_applied:
            gaps.append(
                f"{len(suppressions_applied)} finding(s) downgraded by suppression policy ("
                + ", ".join(sorted(set(suppressions_applied)))
                + "); verify authorization before treating them as compromise."
            )
    # Rule level alone must not turn dual-use administration into compromise.
    strong_evidence = any(
        item["status"] in ("suspicious", "critical")
        and item["kind"] not in _DUAL_USE_KINDS
        and item["kind"] != "siem_mitre_detection"
        for item in findings
    )
    dual_use_downgraded = []
    if not strong_evidence:
        for item in findings:
            if item["kind"] in _DUAL_USE_KINDS and item["status"] in ("suspicious", "critical"):
                item["status"] = "observed"
                item["detail"] += " [dual-use; authorization/context not established]"
                dual_use_downgraded.append(item["kind"])
        if dual_use_downgraded:
            gaps.append(
                "Dual-use commands observed without corroborating malicious context ("
                + ", ".join(sorted(set(dual_use_downgraded)))
                + "); authorization not established, so they are not treated as compromise."
            )
    if not connections:
        gaps.append("No network telemetry retrieved; this is not evidence of benign activity.")
    if not auth:
        gaps.append("No authentication telemetry retrieved; account takeover is not established.")
    if not any("mail" in e.get("location", "").lower() or "postfix" in str(e.get("predecoder", {})).lower() for e in events):
        gaps.append("No mail delivery evidence retrieved; an attachment execution does not prove phishing delivery.")
    owners_by_ref = {(ref.get("index"), ref.get("id")): event.get("agent", {}) for event in events
                     for ref in event.get("_evidence_sources") or [event.get("_evidence") or {}]}
    for item in findings:
        owners = {str(owner.get("id") or owner.get("name") or owner.get("ip")): owner
                  for ref in item.get("evidence_refs", [])
                  if (owner := owners_by_ref.get((ref.get("index"), ref.get("id"))))}
        item["related_hosts"] = list(owners.values())
        if len(owners) == 1:
            owner = next(iter(owners.values()))
            item.setdefault("agent_id", owner.get("id"))
            item.setdefault("host", owner.get("ip") or owner.get("name"))
    findings = aggregate_findings(findings)
    return {"event_count": len(events), "entities": investigation_entities(events), "processes": processes, "connections": connections,
            "files": files, "authentication": auth, "auth_chains": auth_chains, "scan_patterns": scans,
            "lineage": lineage, "findings": findings, "telemetry_gaps": gaps,
            "clock_skew": clock_skew, "dual_use_downgraded": dual_use_downgraded,
            "suppressions_applied": suppressions_applied,
            "requires_investigation": any(
                f["status"] in ("suspicious", "critical")
                and f["kind"] != "siem_mitre_detection"
                for f in findings
            ),
            "multi_stage": len(kinds) >= 2,
            "techniques": sorted({f["technique_id"] for f in findings if f["technique_id"]})}


def assessment_markdown(assessment, search=None):
    lines = ["## Bằng chứng kiểm chứng được và giới hạn kết luận", ""]
    if search:
        lines.append("Phạm vi sự kiện (ISO-8601, giữ offset): `" + json.dumps(search.get("time_range", {})) + "`.")
    lines.append(f"Đã phân tích {assessment.get('event_count', 0)} sự kiện sau khử trùng lặp.")
    lines.extend(["", "| Thời gian UTC | Hành vi | MITRE | Mức bằng chứng | Nguồn index / document ID |", "|---|---|---|---|---|"])
    for finding in assessment.get("findings", []):
        refs = "; ".join(f"{r.get('index') or 'local'}/{r['id']}" for r in finding["evidence_refs"])
        detail = (finding["detail"] + (f" [grouped observations: {finding['occurrence_count']} ; {finding.get('first_seen')} → {finding.get('last_seen')}]" if finding.get("occurrence_count", 1) > 1 else "")).replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {finding.get('timestamp')} | {detail} | {finding['technique_id']} | {finding['status']} | {refs} |")
    lines.extend(["", "### Kết nối quan sát được", ""])
    for connection in assessment.get("connections", []):
        r = connection["evidence_ref"]
        lines.append(f"- {connection['time']}: `{connection['src_ip']} -> {connection['destination_ip']}:{connection['destination_port']}`; process `{connection['image']}`; nguồn `{r.get('index')}/{r['id']}`.")
    lines.extend(["", "### Giới hạn", ""])
    lines.extend("- " + gap for gap in assessment.get("telemetry_gaps", []))
    lines.append("- MITRE là ánh xạ hành vi; trạng thái suspicious cần analyst xác minh ý định và thẩm quyền.")
    return "\n".join(lines)
