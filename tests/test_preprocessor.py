from app.preprocessor import compress_logs, detect_severity, estimate_tokens, extract_timestamp, mask_volatile, parse_events, redact_secrets

TRACE = """2026-12-03 10:15:12 ERROR payments-api Unhandled exception
Traceback (most recent call last):
  File "/app/api.py", line 88, in charge
    conn = engine.connect()
sqlalchemy.exc.TimeoutError: QueuePool limit of size 50 reached
2026-12-03 10:15:13 INFO payments-api next line
"""


def test_timestamp_formats():
    assert extract_timestamp("2026-12-03T10:14:01.123Z INFO x")[0].minute == 14
    assert extract_timestamp("2026/12/03 14:20:15 [error] x")[0].hour == 14
    assert extract_timestamp('1.2.3.4 - - [03/Dec/2026:14:20:01 +0000] "GET / HTTP/1.1" 200 1')[0].second == 1
    assert extract_timestamp("no timestamp here")[0] is None


def test_traceback_is_one_atomic_event():
    events = parse_events(TRACE)
    assert len(events) == 2
    assert events[0]["has_tb"] and events[0]["exc"].startswith("sqlalchemy.exc.TimeoutError")
    assert events[0]["frames"][0][1] == "88"


def test_masking_clusters_repeats_but_keeps_http_status():
    a = mask_volatile("checkout 500 response req_id=9f81c2a0-4b11-4e92-8812-112233445566 from 10.0.0.1")
    b = mask_volatile("checkout 500 response req_id=1a2b3c4d-5e6f-7a8b-9c0d-112233445577 from 10.0.0.9")
    assert a == b and "500" in a
    assert mask_volatile("GET /x status 502") != mask_volatile("GET /x status 504")
    assert "504" not in mask_volatile("loaded rows=504")  # not an HTTP context


def test_severity_detection():
    assert detect_severity("2026-12-03 10:00:00 WARN something") == "WARN"
    assert detect_severity("2026/12/03 14:20:15 [error] 1#1: upstream timed out") == "ERROR"
    assert detect_severity('1.1.1.1 - - [x] "GET / HTTP/1.1" 502 10') == "ERROR"
    assert detect_severity('1.1.1.1 - - [x] "GET / HTTP/1.1" 200 10') == "INFO"
    assert detect_severity("Traceback (most recent call last):") == "ERROR"


def test_secrets_are_redacted():
    out = redact_secrets("login failed api_key=sk-live-abcdef1234567890 Authorization: Bearer abc.def.ghijklmnop")
    assert "abcdef1234567890" not in out and "ghijklmnop" not in out and "<REDACTED>" in out


def test_compress_counts_and_first_last():
    logs = "\n".join(f"2026-12-03 10:00:{i:02d} ERROR api-svc db timeout after {i}s id={i}" for i in range(10))
    r = compress_logs(logs)
    assert r["metrics"]["unique_patterns"] == 1
    p = r["patterns"][0]
    assert p["count"] == 10 and p["first seen"].endswith("10:00:00") and p["last seen"].endswith("10:00:09")


def test_window_anchors_to_log_clock_not_wall_clock():
    logs = "\n".join([
        "2020-01-01 10:00:00 ERROR api-svc old failure",
        "2020-01-01 11:50:00 ERROR api-svc new failure",
        "2020-01-01 12:00:00 ERROR api-svc newest failure",
    ])
    r = compress_logs(logs, window_minutes=30)
    assert r["metrics"]["events_analysed"] == 2


def test_service_filter():
    logs = "2026-12-03 10:00:00 ERROR a-svc boom\n2026-12-03 10:00:01 ERROR b-svc crash\n"
    r = compress_logs(logs, service_filter="b-svc")
    assert [p["service"] for p in r["patterns"]] == ["b-svc"]


def test_logs_without_timestamps_still_work():
    r = compress_logs("ERROR db down\nERROR db down\nWARN slow query\n")
    assert r["metrics"]["events_analysed"] == 3 and r["metrics"]["time_start"] is None


def test_top_n_limits_patterns_and_keeps_deploy_event():
    lines = ["2026-12-03 10:00:00 INFO app-svc Deployment v9 rollout completed"]
    lines += [f"2026-12-03 10:01:{i % 60:02d} ERROR app-svc unique failure kind{chr(97 + i)}x" for i in range(20)]
    r = compress_logs("\n".join(lines), top_n=3)
    assert any(p["is_change"] for p in r["patterns"])  # rare change event survives ranking
    assert len(r["patterns"]) <= 3 + 5


def test_empty_input_raises():
    for bad in ("", "   \n  "):
        try:
            compress_logs(bad)
        except ValueError:
            continue
        raise AssertionError("expected ValueError")


def test_token_estimate():
    assert estimate_tokens("a" * 40) == 10 and estimate_tokens("") == 0
