"""Generate realistic sample incident logs with a PLANTED, known root cause in each.

Deterministic (fixed seed) so the committed .log files can always be regenerated:
    python scripts/generate_sample_logs.py
"""
import random
import uuid
from datetime import datetime, timedelta
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "sample_logs"
rng = random.Random(42)
Entry = tuple  # (datetime, text)


def uid() -> str:
    return str(uuid.UUID(int=rng.getrandbits(128)))


def ip() -> str:
    return f"10.24.{rng.randint(0, 3)}.{rng.randint(2, 250)}"


def ticks(start: datetime, end: datetime, every_s: float):
    t = start
    while t < end:
        yield t
        t += timedelta(seconds=max(0.5, rng.expovariate(1 / every_s)))


def app_line(t, level, svc, msg):
    return (t, f"{t:%Y-%m-%d %H:%M:%S} {level:<5} {svc} {msg}")


def write(name: str, entries) -> None:
    entries.sort(key=lambda e: e[0])
    (OUT / f"{name}.log").write_text("\n".join(text for _, text in entries) + "\n", encoding="utf-8")


# ---------------------------------------------------------------- 01 ------- #
def db_pool_exhaustion():
    """Deploy v2.14.8 leaks DB connections -> pool 50/50 -> timeouts -> retries -> checkout 500s."""
    e: list = []
    d0 = datetime(2026, 12, 3, 10, 0, 0)
    deploy = datetime(2026, 12, 3, 10, 13, 45)
    for t in ticks(d0, datetime(2026, 12, 3, 10, 16, 40), 1.6):
        svc = rng.choice(["payments-api", "checkout-svc", "inventory-svc"])
        if t < deploy or svc != "payments-api":
            e.append(app_line(t, "INFO", svc, f'POST /v1/charge 200 in {rng.randint(18, 95)}ms req_id={uid()}'))
        if rng.random() < 0.04:
            e.append(app_line(t, "INFO", "payments-api", f"pool stats active={rng.randint(8, 22)}/50 idle={rng.randint(10, 30)}"))
    e.append(app_line(deploy, "INFO", "payments-api", "Deployment v2.14.8 rollout completed on pod payments-7f9d"))
    for i, active in enumerate([31, 38, 44, 47, 49]):
        t = deploy + timedelta(seconds=8 * (i + 1))
        e.append(app_line(t, "WARN", "payments-api", f"connection pool usage high (active={active}/50)"))
    for t in ticks(datetime(2026, 12, 3, 10, 14, 1), datetime(2026, 12, 3, 10, 16, 30), 1.2):
        e.append(app_line(t, "ERROR", "payments-api", "db timeout after 30s acquiring connection from pool (active=50/50, overflow=0)"))
    for n, t in enumerate(ticks(datetime(2026, 12, 3, 10, 14, 9), datetime(2026, 12, 3, 10, 16, 20), 2.5)):
        e.append(app_line(t, "WARN", "payments-api", f"retry {n % 5 + 1} of 5 payments-api downstream charge"))
    for t in ticks(datetime(2026, 12, 3, 10, 15, 12), datetime(2026, 12, 3, 10, 16, 35), 1.4):
        e.append(app_line(t, "ERROR", "checkout-svc", f"checkout 500 response from payments-api req_id={uid()}"))
    tb = datetime(2026, 12, 3, 10, 15, 12)
    e.append((tb, f"{tb:%Y-%m-%d %H:%M:%S} ERROR payments-api Unhandled exception in charge handler\n"
        "Traceback (most recent call last):\n"
        '  File "/app/api.py", line 88, in charge\n    conn = engine.connect()\n'
        '  File "/usr/local/lib/python3.11/site-packages/sqlalchemy/pool/impl.py", line 168, in _do_get\n'
        '    raise exc.TimeoutError("QueuePool limit of size 50 overflow 0 reached, connection timed out, timeout 30.00")\n'
        "sqlalchemy.exc.TimeoutError: QueuePool limit of size 50 overflow 0 reached, connection timed out, timeout 30.00"))
    write("01_db_pool_exhaustion", e)


# ---------------------------------------------------------------- 02 ------- #
def nginx_upstream_timeout():
    """/v1/orders/export hangs the app workers -> nginx upstream timeouts -> workers die -> refused."""
    e: list = []
    paths = ["/v1/products", "/v1/cart", "/v1/orders/%d", "/v1/users/me", "/v1/search?q=shoes"]
    start, hang, dead = datetime(2026, 12, 3, 14, 0, 0), datetime(2026, 12, 3, 14, 20, 15), datetime(2026, 12, 3, 14, 20, 25)
    end = datetime(2026, 12, 3, 14, 23, 0)

    def access(t, method, path, status, size):
        return (t, f'{ip()} - - [{t:%d/%b/%Y:%H:%M:%S} +0000] "{method} {path} HTTP/1.1" {status} {size} "-" "Mozilla/5.0"')

    for t in ticks(start, end, 0.8):
        path = rng.choice(paths)
        if "%d" in path:
            path = path % rng.randint(1000, 99999)
        status = 200 if t < hang else rng.choice([200, 200, 502, 504])
        e.append(access(t, "GET", path, status, rng.randint(180, 9000)))
    for t in ticks(datetime(2026, 12, 3, 14, 5, 0), hang, 90):
        e.append(access(t, "POST", "/v1/orders/export", 200, rng.randint(900000, 3000000)))
    e.append((datetime(2026, 12, 3, 14, 19, 40), f"2026/12/03 14:19:40 [warn] 1042#1042: *8790 an upstream response is buffered to a temporary file /var/cache/nginx/proxy_temp/1/00/0000000001 while reading upstream, client: {ip()}, server: api.store.internal, request: \"POST /v1/orders/export HTTP/1.1\""))
    for t in ticks(hang, dead, 1.5):
        e.append((t, f'{t:%Y/%m/%d %H:%M:%S} [error] 1042#1042: *{rng.randint(8800, 8999)} upstream timed out (110: Connection timed out) while reading response header from upstream, client: {ip()}, server: api.store.internal, request: "POST /v1/orders/export HTTP/1.1", upstream: "http://10.24.2.91:8000/v1/orders/export"'))
        e.append(access(t, "POST", "/v1/orders/export", 504, 160))
    for t in ticks(dead, end, 1.3):
        e.append((t, f'{t:%Y/%m/%d %H:%M:%S} [error] 1042#1042: *{rng.randint(9000, 9999)} connect() failed (111: Connection refused) while connecting to upstream, client: {ip()}, server: api.store.internal, request: "GET /v1/health HTTP/1.1", upstream: "http://10.24.2.91:8000/v1/health"'))
        e.append(access(t, "GET", "/v1/health", 502, 150))
    write("02_nginx_upstream_timeout", e)


# ---------------------------------------------------------------- 03 ------- #
def redis_oom_cache_storm():
    """Redis hits maxmemory -> writes rejected -> cache miss storm on Postgres -> auth 503s."""
    e: list = []
    for t in ticks(datetime(2026, 12, 3, 17, 40, 0), datetime(2026, 12, 3, 18, 4, 0), 1.4):
        e.append(app_line(t, "INFO", rng.choice(["auth-gateway", "session-svc"]), f"cache hit user_id={rng.randint(10000, 99999)} in {rng.randint(1, 4)}ms"))
    for pct, minute in [(71.2, 40), (78.9, 47), (86.0, 53), (93.5, 58), (97.1, 1)]:
        t = datetime(2026, 12, 3, 17 if minute > 30 else 18, minute, 5)
        e.append(app_line(t, "INFO" if pct < 90 else "WARN", "session-svc", f"Redis memory usage at {pct}% (maxmemory 2GB)"))
    e.append(app_line(datetime(2026, 12, 3, 18, 2, 10), "WARN", "session-svc", "Redis memory usage at 98.4% (maxmemory 2GB reached)"))
    for t in ticks(datetime(2026, 12, 3, 18, 2, 12), datetime(2026, 12, 3, 18, 3, 40), 0.9):
        e.append(app_line(t, "ERROR", "session-svc", "RedisCommandError: OOM command not allowed when used memory > 'maxmemory'"))
    for t in ticks(datetime(2026, 12, 3, 18, 2, 16), datetime(2026, 12, 3, 18, 3, 40), 0.35):
        e.append(app_line(t, "WARN", "auth-gateway", f"Cache miss fallback to primary Postgres DB for user_id={rng.randint(10000, 99999)}"))
    for t in ticks(datetime(2026, 12, 3, 18, 2, 30), datetime(2026, 12, 3, 18, 3, 40), 12):
        e.append(app_line(t, "WARN", "postgres-exporter", f"primary cpu at {rng.randint(88, 99)}% active_connections={rng.randint(180, 200)}"))
    for t in ticks(datetime(2026, 12, 3, 18, 2, 22), datetime(2026, 12, 3, 18, 3, 40), 1.1):
        e.append(app_line(t, "ERROR", "auth-gateway", "HTTP 503 Service Unavailable: auth threadpool queue full (200/200)"))
    tb = datetime(2026, 12, 3, 18, 2, 12)
    e.append((tb, f"{tb:%Y-%m-%d %H:%M:%S} ERROR session-svc Failed to write session\n"
        "Traceback (most recent call last):\n"
        '  File "/srv/session/store.py", line 52, in save\n    self.redis.setex(key, ttl, payload)\n'
        "redis.exceptions.ResponseError: OOM command not allowed when used memory > 'maxmemory'."))
    write("03_redis_oom_cache_storm", e)


# ---------------------------------------------------------------- 04 ------- #
def memory_leak_oomkilled():
    """Flag enable_report_cache=true at 21:30 -> heap grows -> OOMKilled loop -> gateway 502s."""
    e: list = []
    base = datetime(2026, 12, 3, 21, 0, 0)
    flag = datetime(2026, 12, 3, 21, 30, 0)
    for t in ticks(base, datetime(2026, 12, 3, 22, 20, 0), 2.0):
        e.append((t, f"{t:%Y-%m-%dT%H:%M:%SZ} INFO report-worker generated report id={uid()} rows={rng.randint(100, 9000)}"))
    e.append((flag, f"{flag:%Y-%m-%dT%H:%M:%SZ} INFO report-worker feature flag enable_report_cache=true applied"))
    heap, restarts, stop = 310, 0, datetime(2026, 12, 3, 22, 20, 0)
    t_min = base
    while t_min < stop:
        t_min += timedelta(minutes=1)
        if t_min >= flag:
            heap += rng.randint(62, 78)
        shown = min(heap, 1010)
        level = "INFO" if shown < 800 else "WARN"
        pause = rng.randint(20, 40) if shown < 800 else rng.randint(400, 900)
        e.append((t_min, f"{t_min:%Y-%m-%dT%H:%M:%SZ} {level} report-worker heap={shown}MB limit=1024MB gc_pause={pause}ms"))
        if heap >= 1000:
            restarts += 1
            k = t_min + timedelta(seconds=20)
            e.append((k, f"{k:%Y-%m-%dT%H:%M:%SZ} ERROR kubelet Container report-worker OOMKilled (exit code 137, memory limit 1Gi) restartCount={restarts}"))
            e.append((k + timedelta(seconds=4), f"{k + timedelta(seconds=4):%Y-%m-%dT%H:%M:%SZ} WARN kubelet Back-off restarting failed container report-worker"))
            for s in ticks(k, k + timedelta(seconds=45), 3):
                e.append((s, f"{s:%Y-%m-%dT%H:%M:%SZ} ERROR api-gateway 502 Bad Gateway from report-worker for GET /v1/reports/{rng.randint(1000, 9999)}"))
            heap = 310
    write("04_memory_leak_oomkilled", e)


# ---------------------------------------------------------------- 05 ------- #
def bad_deploy_missing_config():
    """v1.9.0 needs PAYMENT_GATEWAY_SECRET which was never added -> crash loop at boot."""
    e: list = []
    base = datetime(2026, 12, 3, 9, 0, 0)
    roll = datetime(2026, 12, 3, 9, 30, 0)
    for t in ticks(base, datetime(2026, 12, 3, 9, 40, 0), 1.5):
        svc = "orders-api"
        if t < roll:
            e.append(app_line(t, "INFO", svc, f"GET /v1/orders/{rng.randint(1000, 99999)} 200 in {rng.randint(8, 70)}ms"))
    e.append(app_line(roll, "INFO", "orders-api", "Deployment v1.9.0 rollout started (3 replicas)"))
    for n in range(14):
        t = roll + timedelta(seconds=6 + n * 38)
        e.append((t, f"{t:%Y-%m-%d %H:%M:%S} ERROR orders-api Application failed to start\n"
            "Traceback (most recent call last):\n"
            '  File "/app/main.py", line 21, in <module>\n    settings = load_settings()\n'
            '  File "/app/config.py", line 14, in load_settings\n    secret = os.environ["PAYMENT_GATEWAY_SECRET"]\n'
            "KeyError: 'PAYMENT_GATEWAY_SECRET'"))
        e.append(app_line(t + timedelta(seconds=3), "WARN", "kubelet", f"Back-off restarting failed container orders-api pod=orders-api-{rng.choice(['6c4d', '9ab2', 'f31e'])}"))
    for t in ticks(roll + timedelta(seconds=10), roll + timedelta(minutes=9), 4):
        e.append(app_line(t, "WARN", "kubelet", "Readiness probe failed: HTTP probe failed with statuscode: 503"))
        e.append(app_line(t, "ERROR", "ingress", f"503 Service Unavailable for GET /v1/orders/{rng.randint(1000, 99999)} no healthy upstream"))
    write("05_bad_deploy_missing_config", e)


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    for fn in (db_pool_exhaustion, nginx_upstream_timeout, redis_oom_cache_storm, memory_leak_oomkilled, bad_deploy_missing_config):
        fn()
    for p in sorted(OUT.glob("*.log")):
        print(f"{p.name}: {len(p.read_text().splitlines())} lines, {p.stat().st_size / 1024:.1f} KB")
