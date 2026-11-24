"""Structured IOC parsing for IP:Port, rule/document and natural-language input."""
import ipaddress
import re

_IPV4 = r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?![\w.])"
_DOMAIN = r"(?<![\w.-])((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63})(?![\w.-])"
_HASH = r"(?<!\w)([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})(?!\w)"
_URL = r"(https?://[^\s\"'<>]+)"


def _valid_ipv4(value):
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def parse_ioc(value):
    """Return {value, port, kind}; split IPv4:Port without breaking IPv6."""
    text = str(value or "").strip()
    match = re.fullmatch(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})", text)
    if match and _valid_ipv4(match.group(1)):
        port = int(match.group(2))
        if 1 <= port <= 65535:
            return {"value": match.group(1), "port": port, "kind": "ip_port"}
    return {"value": text, "port": None, "kind": "ioc"}


def extract_ioc_from_text(text):
    """Extract the first concrete IOC from a sentence, if any."""
    value = str(text or "")
    for pattern in (_IPV4, _URL, _HASH, _DOMAIN):
        match = re.search(pattern, value)
        if match:
            candidate = match.group(1)
            if pattern == _IPV4 and not _valid_ipv4(candidate):
                continue
            return candidate
    return None
