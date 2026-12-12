"""Deterministic log pre-processing: parse -> filter -> cluster -> rank -> condense.

The goal is to hand the LLM a few hundred tokens of *evidence* instead of
thousands of raw lines. Everything here is plain Python (no LLM, no network),
so it is fast, free, testable and reproducible.

Pipeline
    1. parse_events      group raw lines into events (multi-line tracebacks stay together)
    2. filter            optional service filter + time window anchored to the log's own clock
    3. cluster           mask volatile tokens (ids, IPs, numbers) so repeats share one key
    4. rank              severity first, then frequency; always keep rare "change" events
    5. condense          chronological, one compact line per pattern
"""
import re
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

# --------------------------------------------------------------------------- #
# Timestamps
# --------------------------------------------------------------------------- #
# (regex, strptime format, replace "T" with " " before parsing?)
TIMESTAMP_PATTERNS = [
    # ISO-8601: 2026-12-03 10:14:01 / 2026-12-03T10:14:01.123Z
    (re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"), "%Y-%m-%d %H:%M:%S", True),
    # nginx error log: 2026/12/03 10:14:01
    (re.compile(r"(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})"), "%Y/%m/%d %H:%M:%S", False),
    # nginx / Apache access log: 03/Dec/2026:10:14:01
    (re.compile(r"(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2})"), "%d/%b/%Y:%H:%M:%S", False),
]
TS_SEARCH_WINDOW = 80  # a real log timestamp sits near the start of the line


def extract_timestamp(line: str) -> Tuple[Optional[datetime], Optional[re.Match]]:
    head = line[:TS_SEARCH_WINDOW]
    for pattern, fmt, iso in TIMESTAMP_PATTERNS:
        match = pattern.search(head)
        if not match:
            continue
        raw = match.group(1)
        if iso:
            raw = raw.replace("T", " ")
        try:
            return datetime.strptime(raw, fmt), match
        except ValueError:
            continue
    return None, None


# --------------------------------------------------------------------------- #
# Severity
# --------------------------------------------------------------------------- #
SEVERITY_REGEX = re.compile(
    r"\b(CRITICAL|CRIT|FATAL|EMERG|ALERT|ERROR|ERR|WARNING|WARN|NOTICE|INFO|DEBUG)\b",
    re.IGNORECASE,
)
SEVERITY_ALIASES = {
    "CRITICAL": "CRITICAL", "CRIT": "CRITICAL", "FATAL": "CRITICAL",
    "EMERG": "CRITICAL", "ALERT": "CRITICAL",
    "ERROR": "ERROR", "ERR": "ERROR",
    "WARNING": "WARN", "WARN": "WARN",
    "NOTICE": "INFO", "INFO": "INFO", "DEBUG": "DEBUG",
}
SEVERITY_WEIGHT = {"CRITICAL": 4, "ERROR": 3, "WARN": 2, "INFO": 1, "DEBUG": 0}

# nginx/Apache access line: ... "GET /x HTTP/1.1" 502 157
ACCESS_LOG_REGEX = re.compile(r'"\s+(\d{3})\s+(?:\d+|-)\b')
ERROR_HINT_REGEX = re.compile(
    r"\b(exception|traceback|failed|failure|panic|oomkilled|refused|timed out|timeout)\b",
    re.IGNORECASE,
)
HTTP_STATUS_KEEP = {"401", "403", "404", "408", "429", "500", "502", "503", "504"}
STATUS_BEFORE_RE = re.compile(r"""(?:HTTP(?:/\d(?:\.\d)?)?["']?|status(?:code)?|code|response|error|returned)\s*[:=]?\s*$""", re.I)
STATUS_AFTER_RE = re.compile(
    r"\s*(?:response|Service|Bad Gateway|Gateway|Internal|Not Found|Forbidden|Unauthorized|Too Many|Request Timeout)", re.I
)


def detect_severity(line: str) -> str:
    access = ACCESS_LOG_REGEX.search(line)
    if access:
        status = access.group(1)
        if status.startswith("5"):
            return "ERROR"
        if status.startswith("4"):
            return "WARN"
        return "INFO"
    level = SEVERITY_REGEX.search(line[:100])
    if level:
        return SEVERITY_ALIASES[level.group(1).upper()]
    if ERROR_HINT_REGEX.search(line):
        return "ERROR"
    return "INFO"


# --------------------------------------------------------------------------- #
# Masking and redaction
# --------------------------------------------------------------------------- #
UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b|\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{8,}\b")
# a number not glued to a letter/underscore/dot/hyphen before it (keeps v2.14.8, pod-7f9d)
NUM_RE = re.compile(r"(?<![A-Za-z_.\-])\d+(?:\.\d+)?")

SECRET_KV_RE = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?key|secret|token|passwd|password|authorization)(\s*[=:]\s*)(?:Bearer\s+)?[^\s,;\"']+"
)
BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")
AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
LONG_KEY_RE = re.compile(r"\b(?:sk|pk|ghp|gho|xox[bap])[-_][A-Za-z0-9_-]{16,}\b")


def redact_secrets(text: str) -> str:
    """Strip credentials before anything leaves the server (logs often leak them)."""
    text = SECRET_KV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}<REDACTED>", text)
    text = BEARER_RE.sub("Bearer <REDACTED>", text)
    text = AWS_KEY_RE.sub("<REDACTED>", text)
    return LONG_KEY_RE.sub("<REDACTED>", text)


def mask_volatile(text: str) -> str:
    """Replace values that differ between otherwise identical errors."""
    text = UUID_RE.sub("<UUID>", text)
    text = IPV4_RE.sub("<IP>", text)
    text = HEX_RE.sub("<HEX>", text)
    # keep HTTP 4xx/5xx codes (502 vs 504 are different failure modes) but only when the
    # surrounding words show it really is a status code, so "rows=504" is still masked
    def _num(m: re.Match) -> str:
        value = m.group(0)
        if value in HTTP_STATUS_KEEP:
            before = text[max(0, m.start() - 24): m.start()]
            after = text[m.end(): m.end() + 24]
            if STATUS_BEFORE_RE.search(before) or STATUS_AFTER_RE.match(after):
                return value
        return "<NUM>"

    return NUM_RE.sub(_num, text)


# --------------------------------------------------------------------------- #
# Misc helpers
# --------------------------------------------------------------------------- #
def estimate_tokens(text: str) -> int:
    """Rough LLM token estimate (~4 characters per token for English/log text)."""
    return max(1, len(text) // 4) if text else 0


SERVICE_RE = re.compile(r"^([a-z][a-z0-9]*(?:[-_.][a-z0-9]+)+)(?=\s)")
ACCESS_REQUEST_RE = re.compile(r'"([A-Z]{3,7}) (\S+) HTTP/[\d.]+')
NGINX_ERROR_RE = re.compile(r"\[(?:emerg|alert|crit|error|warn|notice|info|debug)\]\s+\d+#\d+")
FRAME_RE = re.compile(r'File "([^"]+)", line (\d+), in (\S+)')
CHANGE_RE = re.compile(
    r"\b(deploy\w*|rollout|rolled|rollback|release\w*|restart\w*|reload\w*|migrat\w+|scal(?:e|ed|ing)|"
    r"failover|upgrad\w+|feature[ _-]flag\w*|config(?:uration)?\s+(?:change|update)\w*|"
    r"oomkill\w*|evict\w*|back-off|started|shutting down)\b",
    re.IGNORECASE,
)
MAX_MESSAGE_CHARS = 220
MAX_CHANGE_EVENTS = 5


def _clean_message(line: str, ts_match: Optional[re.Match]) -> Tuple[str, str, Optional[str]]:
    """Return (severity, message_without_ts_level_service, service)."""
    severity = detect_severity(line)
    text = line
    if ts_match:
        text = text[: ts_match.start()] + " " + text[ts_match.end():]
    text = re.sub(r"\[\s*(?:[+-]\d{4})?\s*\]", " ", text)  # leftover "[ +0000]" from access logs
    level = SEVERITY_REGEX.search(text[:60])
    if level:
        text = text[: level.start()] + " " + text[level.end():]
    text = re.sub(r"^[\s\-:|\[\]]+", "", text)
    text = re.sub(r"\s+", " ", text).strip()

    service: Optional[str] = None
    access = ACCESS_LOG_REGEX.search(line)
    request = ACCESS_REQUEST_RE.search(line) if access else None
    if request:
        text = f"{request.group(1)} {request.group(2)} status {access.group(1)}"
    if NGINX_ERROR_RE.search(line) or access:
        service = "nginx"
    else:
        found = SERVICE_RE.match(text)
        if found:
            service = found.group(1)
            text = text[len(service):].strip()
        else:
            kv = re.search(r"\b(?:service|svc|app)=([\w.-]+)", text)
            if kv:
                service = kv.group(1)
    return severity, text, service


# --------------------------------------------------------------------------- #
# 1. Parse
# --------------------------------------------------------------------------- #
def parse_events(raw_logs: str) -> List[Dict[str, Any]]:
    """Group raw lines into events. A Python traceback is ONE atomic block."""
    lines = raw_logs.splitlines()
    has_timestamps = any(
        extract_timestamp(l)[0] for l in lines if l.strip() and not l[0].isspace()
    )
    events: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None
    in_traceback = False

    for line in lines:
        if not line.strip():
            continue
        stripped = line.strip()
        ts, ts_match = (None, None) if line[0].isspace() else extract_timestamp(line)

        if current is not None and in_traceback and ts is None:
            current["block"].append(line)
            frame = FRAME_RE.search(line)
            if frame:
                current["frames"].append(frame.groups())
            elif not (
                line[0].isspace()
                or stripped.startswith(("File ", "Traceback", "During handling", "The above exception"))
            ):
                current["exc"] = stripped  # last non-frame line = the exception
                in_traceback = False
            continue

        continues_previous = (
            current is not None
            and ts is None
            and (has_timestamps or line[0].isspace() or stripped.startswith("Traceback"))
        )
        if continues_previous:
            current["block"].append(line)
            if "Traceback (most recent call last)" in line:
                current["has_tb"] = True
                in_traceback = True
            continue

        current = {
            "ts": ts,
            "ts_match": ts_match,
            "first_line": line,
            "block": [line],
            "frames": [],
            "exc": None,
            "has_tb": "Traceback (most recent call last)" in line,
            "order": len(events),
        }
        in_traceback = current["has_tb"]
        events.append(current)
    return events


# --------------------------------------------------------------------------- #
# 2. Filter
# --------------------------------------------------------------------------- #
def _annotate(events: List[Dict[str, Any]]) -> None:
    for ev in events:
        ev["severity"], ev["message"], ev["service"] = _clean_message(ev["first_line"], ev["ts_match"])


def _apply_filters(
    events: List[Dict[str, Any]], service_filter: Optional[str], window_minutes: Optional[int]
) -> List[Dict[str, Any]]:
    kept = events
    if window_minutes:
        stamps = [e["ts"] for e in events if e["ts"]]
        if stamps:
            # anchor to the LOG's newest timestamp, not wall-clock time, so old
            # incident logs (post-mortems) still work
            cutoff = max(stamps) - timedelta(minutes=window_minutes)
            kept = [e for e in kept if e["ts"] is None or e["ts"] >= cutoff]
    if service_filter and service_filter.strip():
        needle = service_filter.strip().lower()
        kept = [
            e for e in kept
            if needle in (e["service"] or "").lower() or needle in e["first_line"].lower()
        ]
    return kept


# --------------------------------------------------------------------------- #
# 3. Cluster
# --------------------------------------------------------------------------- #
def _frame_label(frame: Tuple[str, str, str]) -> str:
    path, line_no, func = frame
    tail = "/".join(path.replace("\\", "/").split("/")[-2:])
    return f"{tail}:{line_no} in {func}"


def _new_pattern(ev: Dict[str, Any], key: str, severity: str, message: str, kind: str) -> Dict[str, Any]:
    return {
        "key": key,
        "kind": kind,
        "severity": severity,
        "service": ev["service"],
        "count": 0,
        "_first": ev["ts"],
        "_last": ev["ts"],
        "example": message,
        "last_example": message,
        "order": ev["order"],
        "is_change": False,
    }


def _cluster(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    patterns: Dict[str, Dict[str, Any]] = {}

    def add(ev: Dict[str, Any], key: str, severity: str, message: str, kind: str) -> None:
        pat = patterns.get(key)
        if pat is None:
            pat = patterns[key] = _new_pattern(ev, key, severity, message, kind)
        pat["count"] += 1
        pat["last_example"] = message
        if ev["ts"]:
            if pat["_first"] is None or ev["ts"] < pat["_first"]:
                pat["_first"] = ev["ts"]
            if pat["_last"] is None or ev["ts"] > pat["_last"]:
                pat["_last"] = ev["ts"]
        if SEVERITY_WEIGHT[severity] > SEVERITY_WEIGHT[pat["severity"]]:
            pat["severity"] = severity

    for ev in events:
        severity, message = ev["severity"], ev["message"]
        is_bare_traceback = message.startswith("Traceback")
        if not is_bare_traceback:
            if severity != "DEBUG":
                message = redact_secrets(message)
                add(ev, f"{ev['service']}|{mask_volatile(message)}", severity, message, "log")
        if ev["has_tb"]:
            exc = redact_secrets(ev["exc"] or "Traceback (incomplete)")
            where = " <- ".join(_frame_label(f) for f in reversed(ev["frames"][-2:]))
            text = f"{exc} @ {where}" if where else exc
            tb_sev = "ERROR" if SEVERITY_WEIGHT[severity] < SEVERITY_WEIGHT["ERROR"] else severity
            add(ev, f"TB|{ev['service']}|{mask_volatile(exc)}", tb_sev, text, "traceback")

    result = []
    for pat in patterns.values():
        pat["is_change"] = bool(CHANGE_RE.search(pat["example"])) and pat["severity"] in ("INFO", "WARN")
        result.append(pat)
    return result


# --------------------------------------------------------------------------- #
# 4. Rank / select
# --------------------------------------------------------------------------- #
def _select(patterns: List[Dict[str, Any]], top_n: int) -> List[Dict[str, Any]]:
    ranked = sorted(
        patterns,
        key=lambda p: (-SEVERITY_WEIGHT[p["severity"]], -p["count"], p["order"]),
    )
    chosen = ranked[:top_n]
    chosen_ids = {id(p) for p in chosen}

    # Rare change events (deploy, restart, flag flip) are often THE root cause but
    # have low severity. Keep the ones closest in time to the first real error.
    error_times = [
        p["_first"] for p in patterns
        if SEVERITY_WEIGHT[p["severity"]] >= SEVERITY_WEIGHT["ERROR"] and p["_first"]
    ]
    anchor = min(error_times) if error_times else None
    changes = [p for p in patterns if p["is_change"] and p["count"] <= 10 and id(p) not in chosen_ids]
    if anchor:
        changes = [p for p in changes if p["_first"]]
        changes.sort(key=lambda p: abs((p["_first"] - anchor).total_seconds()))
    chosen += changes[:MAX_CHANGE_EVENTS]

    far = datetime.max
    chosen.sort(key=lambda p: (p["_first"] or far, p["order"]))
    return chosen


# --------------------------------------------------------------------------- #
# 5. Condense
# --------------------------------------------------------------------------- #
def _fmt(dt: Optional[datetime], multiday: bool) -> str:
    if dt is None:
        return "--:--:--"
    return dt.strftime("%m-%d %H:%M:%S") if multiday else dt.strftime("%H:%M:%S")


def _drift(first: str, last: str) -> str:
    """Tokens that changed between first and last occurrence (e.g. heap=612MB -> heap=1011MB)."""
    if first == last:
        return ""
    seen = set(first.split())
    changed = [t[:24] for t in last.split() if t not in seen]
    return " ".join(changed[:4])


def _public_pattern(p: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "severity": p["severity"],
        "service": p["service"],
        "count": p["count"],
        "first seen": p["_first"].strftime("%Y-%m-%d %H:%M:%S") if p["_first"] else None,
        "last seen": p["_last"].strftime("%Y-%m-%d %H:%M:%S") if p["_last"] else None,
        "message": p["example"][:MAX_MESSAGE_CHARS],
        "drift": _drift(p["example"], p["last_example"]) if p["count"] >= 3 else "",
        "kind": p["kind"],
        "is_change": p["is_change"],
    }


def compress_logs(
    raw_logs: str,
    service_filter: Optional[str] = None,
    window_minutes: Optional[int] = None,
    top_n: int = 15,
) -> Dict[str, Any]:
    if not raw_logs or not raw_logs.strip():
        raise ValueError("No log content provided.")

    events = parse_events(raw_logs)
    if not events:
        raise ValueError("No log lines could be parsed.")
    _annotate(events)
    total_events = len(events)
    kept = _apply_filters(events, service_filter, window_minutes)
    if not kept:
        raise ValueError("No log events match the service filter / time window.")

    all_patterns = _cluster(kept)
    selected = _select(all_patterns, top_n)
    public = [_public_pattern(p) for p in selected]

    stamps = [e["ts"] for e in kept if e["ts"]]
    start, end = (min(stamps), max(stamps)) if stamps else (None, None)
    multiday = bool(start and end and start.date() != end.date())

    services: Dict[str, int] = {}
    for e in kept:
        if e["service"]:
            services[e["service"]] = services.get(e["service"], 0) + 1

    omitted = len(all_patterns) - len(selected)
    header = [
        "INCIDENT LOG SUMMARY (pre-processed; times are the logs' own clock)",
        f"Range: {start} -> {end}" if start else "Range: no timestamps found",
        f"Events analysed: {len(kept)} | unique patterns: {len(all_patterns)} | shown: {len(selected)}",
        "Services: " + (", ".join(f"{k}({v})" for k, v in sorted(services.items(), key=lambda i: -i[1])[:8]) or "unknown"),
        "Columns: first|last|xCOUNT|SEVERITY|service|message [last: tokens that changed]",
    ]
    rows = []
    for p in public:
        first = p["first seen"] and _fmt(datetime.strptime(p["first seen"], "%Y-%m-%d %H:%M:%S"), multiday)
        last = p["last seen"] and _fmt(datetime.strptime(p["last seen"], "%Y-%m-%d %H:%M:%S"), multiday)
        row = f"{first or '--:--:--'}|{last or '--:--:--'}|x{p['count']}|{p['severity']}|{p['service'] or '-'}|{p['message']}"
        if p["drift"]:
            row += f" [last: {p['drift']}]"
        rows.append(row)
    footer = [f"({omitted} lower-priority patterns omitted)"] if omitted > 0 else []
    condensed = "\n".join(header + rows + footer)

    raw_tokens = estimate_tokens(raw_logs)
    condensed_tokens = estimate_tokens(condensed)
    return {
        "patterns": public,
        "condensed_prompt_text": condensed,
        "metrics": {
            "raw_lines": len(raw_logs.splitlines()),
            "events_total": total_events,
            "events_analysed": len(kept),
            "unique_patterns": len(all_patterns),
            "patterns_sent": len(selected),
            "raw_tokens_est": raw_tokens,
            "condensed_tokens_est": condensed_tokens,
            "token_reduction_pct": round((1 - condensed_tokens / raw_tokens) * 100, 1),
            "time_start": str(start) if start else None,
            "time_end": str(end) if end else None,
        },
    }
