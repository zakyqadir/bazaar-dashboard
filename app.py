"""bazaar-dashboard — Bazaar planner (native, read-only).

Meniru planner app Bazaar (postgres lokal `bazaar` :5433): filter periode/store/status,
legenda status, tabel summary per store + baris REGION, dan gantt-lite per minggu.
Baca-saja; input event tetap di app asli.

Dijalankan dengan venv bazaar (psycopg). Publik: control.mataharijakarta.cloud/bazaar
(portal proxy /bazaar/*, APP_BASE=/bazaar).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ENV_FILE = ROOT / ".env"
SECRET_FILE = ROOT / ".secret"
COOKIE = "bzd_session"
import mds_sso as mds  # FEAT-025: kuki sesi bersama lintas subdomain
SESSION_TTL = 8 * 3600
MAX_FAILS, FAIL_WINDOW, MAX_BODY = 5, 600, 4096
JKT = timezone(timedelta(hours=7))
STATUSES = ("POTENTIAL", "NEGOTIATION", "CONFIRMED", "CANCELLED")
PRESETS = {
    "1M3F": "1 month back / 3 forward",
    "QUARTER": "This quarter",
    "NEXT6": "Next 6 months",
    "ALL": "All",
}


def load_env(path: Path = ENV_FILE) -> None:
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        if k.strip() and k.strip() not in os.environ:
            os.environ[k.strip()] = v.strip().strip('"').strip("'")


def secret_key() -> bytes:
    if SECRET_FILE.exists():
        data = SECRET_FILE.read_bytes().strip()
        if len(data) >= 32:
            return data
    key = secrets.token_hex(32).encode()
    SECRET_FILE.write_bytes(key)
    return key


load_env()
BASE = (os.environ.get("APP_BASE") or "").rstrip("/")
PORTAL_CHANGE = os.environ.get(
    "PORTAL_CHANGE_URL", "https://control.mataharijakarta.cloud/change-password")
HOST = os.environ.get("BZ_HOST", "127.0.0.1")
PORT = int(os.environ.get("BZ_PORT", "8098"))
DSN = os.environ.get("DATABASE_URL") or "postgresql://bazaar_app@127.0.0.1:5433/bazaar"
SECRET = secret_key()
SB_URL = (os.environ.get("LOC_SB_URL") or "").rstrip("/")
SB_KEY = os.environ.get("LOC_SB_KEY") or ""


def sso_secret() -> bytes:
    v = os.environ.get("SSO_SECRET") or ""
    if len(v) < 32:
        raise RuntimeError("SSO_SECRET belum diset")
    return v.encode()


# ------------------------------------------------------------------ session/auth
def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _b64d(txt: str) -> bytes:
    return base64.urlsafe_b64decode(txt + "=" * (-len(txt) % 4))


def sign_session(user: dict) -> str:
    payload = dict(user, exp=int(time.time()) + SESSION_TTL)
    body = _b64e(json.dumps(payload, separators=(",", ":")).encode())
    return f"{body}.{hmac.new(SECRET, body.encode(), hashlib.sha256).hexdigest()}"


def verify_session(token: str | None) -> dict | None:
    if not token or "." not in token:
        return None
    body, _, mac = token.rpartition(".")
    if not hmac.compare_digest(mac, hmac.new(SECRET, body.encode(), hashlib.sha256).hexdigest()):
        return None
    try:
        payload = json.loads(_b64d(body))
    except Exception:
        return None
    return payload if isinstance(payload, dict) and int(payload.get("exp", 0)) >= time.time() else None


def read_sso(token: str) -> dict | None:
    if not token or "." not in token:
        return None
    body, _, sig = token.rpartition(".")
    if not hmac.compare_digest(sig, hmac.new(sso_secret(), body.encode(), hashlib.sha256).hexdigest()):
        return None
    try:
        data = json.loads(_b64d(body))
    except Exception:
        return None
    if not isinstance(data, dict) or float(data.get("exp", 0)) < time.time():
        return None
    return data if str(data.get("nik") or "").strip() else None


_FAILS: dict[str, list[float]] = {}
_LOCK = threading.Lock()


def too_many(nik: str) -> bool:
    now = time.time()
    with _LOCK:
        hits = [t for t in _FAILS.get(nik, []) if now - t < FAIL_WINDOW]
        _FAILS[nik] = hits
        return len(hits) >= MAX_FAILS


def record_fail(nik: str) -> None:
    with _LOCK:
        _FAILS.setdefault(nik, []).append(time.time())


def sb_get(table: str, params: dict) -> list:
    url = f"{SB_URL}/rest/v1/{table}?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"apikey": SB_KEY,
                                               "Authorization": f"Bearer {SB_KEY}",
                                               "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8", "replace") or "[]")


def profile_for_nik(nik: str) -> dict | None:
    rows = sb_get("core_employee_master", {"select": "ID,Name,ROLE,Store_Code",
                                           "ID": f"ilike.{nik.strip().upper()}",
                                           "is_active": "eq.true", "limit": "1"})
    if not rows:
        return None
    r = rows[0]
    return {"nik": str(r.get("ID") or ""), "name": str(r.get("Name") or ""),
            "role": str(r.get("ROLE") or "").upper(), "store": str(r.get("Store_Code") or "")}


def verify_pin(nik: str, pin: str) -> tuple[dict | None, str]:
    nik = " ".join(nik.split()).upper()
    pin = pin.strip()
    if not nik or not pin:
        return None, "NIK dan PIN wajib diisi."
    if too_many(nik):
        return None, "Terlalu banyak percobaan. Tunggu beberapa menit."
    rows = sb_get("core_employee_master", {"select": "ID,Name,ROLE,Store_Code,Password,is_active",
                                           "ID": f"ilike.{nik}", "is_active": "eq.true", "limit": "1"})
    if not rows:
        record_fail(nik)
        return None, "NIK tidak terdaftar atau tidak aktif."
    stored = str(rows[0].get("Password") or "")
    digest = hashlib.sha256(pin.encode()).hexdigest()
    if not stored or not (hmac.compare_digest(stored, pin) or hmac.compare_digest(stored.lower(), digest)):
        record_fail(nik)
        return None, "PIN salah."
    with _LOCK:
        _FAILS.pop(nik, None)
    r = rows[0]
    return {"nik": str(r.get("ID") or ""), "name": str(r.get("Name") or ""),
            "role": str(r.get("ROLE") or "").upper(), "store": str(r.get("Store_Code") or "")}, ""


# ------------------------------------------------------------------------- data
def db_events() -> list[dict]:
    import psycopg
    with psycopg.connect(DSN) as conn:
        rows = conn.execute(
            """select e.id, e.store_code, coalesce(nullif(e.bazaar_name,''), l.name) as name,
                      coalesce(l.name, e.bazaar_name) as location, e.area_type, e.mall_name,
                      e.start_date, e.end_date, e.status, e.pic
               from bazaar_event e
               left join bazaar_location l on l.id = e.location_id
               order by e.start_date desc, e.store_code"""
        ).fetchall()
    keys = ("id", "store_code", "name", "location", "area_type", "mall_name",
            "start_date", "end_date", "status", "pic")
    return [dict(zip(keys, r)) for r in rows]


def preset_range(preset: str, today: date, earliest: date | None = None) -> tuple[date, date]:
    """Sama dengan planner asli (templates/planner.html → setRange)."""
    if preset == "1M3F":            # default: -30 hari .. +90 hari
        return today - timedelta(days=30), today + timedelta(days=90)
    if preset == "QUARTER":         # q4: awal kuartal .. akhir kuartal
        start = date(today.year, (today.month - 1) // 3 * 3 + 1, 1)
        end_month = (today.month - 1) // 3 * 3 + 3
        end = date(today.year + (1 if end_month == 12 else 0), end_month % 12 + 1, 1) - timedelta(days=1)
        return start, end
    if preset == "NEXT6":           # h2: awal bulan ini .. +180 hari
        return today.replace(day=1), today + timedelta(days=180)
    return (earliest or today), today + timedelta(days=365)   # all


def week_start(d: date) -> date:
    return d - timedelta(days=d.weekday())


def active_stores() -> list[str]:
    try:
        rows = sb_get("core_store_config", {"select": "Store_Code", "is_active": "eq.true", "limit": "500"})
        return sorted({str(r.get("Store_Code") or "").strip() for r in rows if str(r.get("Store_Code") or "").strip()})
    except Exception:
        return []


def build_view(profile: dict, events: list[dict], qs: dict) -> dict:
    one = lambda k, d="": (qs.get(k) or [d])[0]
    preset = one("preset", "1M3F").upper()
    if preset not in PRESETS:
        preset = "1M3F"
    status = one("status", "ALL").upper()
    store_filter = one("store", "ALL")
    today = datetime.now(JKT).date()

    earliest = min((e["start_date"] for e in events if e.get("start_date")), default=None)
    d_from, d_to = preset_range(preset, today, earliest)
    frm, to = one("from"), one("to")
    if frm:
        try:
            d_from = date.fromisoformat(frm)
        except ValueError:
            pass
    if to:
        try:
            d_to = date.fromisoformat(to)
        except ValueError:
            pass

    codes = sorted({str(e.get("store_code") or "").strip() for e in events if e.get("store_code")})
    master = active_stores()
    if master:                      # planner asli hanya menampilkan store aktif di master
        codes = [c for c in codes if c in master]
    role = profile.get("role") or ""
    allowed = codes if (role in ("RM", "ADMIN", "ADM") or not profile.get("store")) else [profile["store"]]
    sel = store_filter if store_filter in allowed else "ALL"

    rows = []
    for e in events:
        code = str(e.get("store_code") or "").strip()
        if code not in allowed or (sel != "ALL" and code != sel):
            continue
        if status != "ALL" and str(e.get("status") or "").upper() != status:
            continue
        start, end = e.get("start_date"), e.get("end_date") or e.get("start_date")
        if not start:
            continue
        if end < d_from or start > d_to:
            continue
        rows.append(e)

    counts = {s: 0 for s in STATUSES}
    for e in rows:
        st = str(e.get("status") or "").upper()
        if st in counts:
            counts[st] += 1

    # summary per store + baris region
    summary = {}
    for e in rows:
        code = str(e.get("store_code") or "").strip()
        b = summary.setdefault(code, {"code": code, "total": 0, **{s: 0 for s in STATUSES}})
        b["total"] += 1
        st = str(e.get("status") or "").upper()
        if st in b:
            b[st] += 1
    summary_rows = sorted(summary.values(), key=lambda b: b["code"])
    region = {"code": "REGION", "total": sum(b["total"] for b in summary_rows),
              **{s: sum(b[s] for b in summary_rows) for s in STATUSES}}

    # gantt-lite: minggu dari d_from..d_to (maks 26 minggu)
    w_start = week_start(d_from)
    weeks = []
    cur = w_start
    while cur <= d_to and len(weeks) < 30:
        weeks.append(cur)
        cur += timedelta(days=7)
    gantt = {}
    for e in rows:
        code = str(e.get("store_code") or "").strip()
        gantt.setdefault(code, []).append(e)

    gantt_rows = []
    for code in sorted(gantt):
        for e in sorted(gantt[code], key=lambda x: x.get("start_date")):
            start, end = e.get("start_date"), e.get("end_date") or e.get("start_date")
            cells = []
            for w in weeks:
                w_end = w + timedelta(days=6)
                if start <= w_end and end >= w:
                    cells.append(str(e.get("status") or "").upper())
                else:
                    cells.append("")
            gantt_rows.append({"store": code, "name": e.get("location") or e.get("name") or "",
                               "status": str(e.get("status") or "").upper(), "cells": cells})

    return {"rows": rows, "counts": counts, "summary": summary_rows, "region": region,
            "weeks": [w.strftime("%d/%m") for w in weeks], "gantt": gantt_rows,
            "preset": preset, "status": status, "sel": sel, "allowed": allowed,
            "from": d_from.isoformat(), "to": d_to.isoformat(), "total": len(rows),
            "today": today.isoformat(), "stores": {c: "" for c in codes}}


# ------------------------------------------------------------------------- html
CSS = """
:root{--bg:#f6f6f7;--card:#fff;--ink:#16171a;--muted:#6b7280;--line:#e4e4e7;--accent:#c7141a;
--ok:#0f7a3d;--warn:#b45309;--plan:#2563eb;--done:#6b7280}
:root[data-theme="light"]{--bg:#f6f6f7;--card:#fff;--ink:#16171a;--muted:#6b7280;--line:#e4e4e7;--accent:#c7141a;--ok:#0f7a3d;--warn:#b45309}
:root[data-theme="dark"]{--bg:#111214;--card:#191a1d;--ink:#ececef;--muted:#9aa0aa;--line:#2a2c31;--accent:#f2595f;--ok:#4ade80;--warn:#fbbf24}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#111214;--card:#191a1d;--ink:#ececef;--muted:#9aa0aa;--line:#2a2c31;--accent:#f2595f;--ok:#4ade80;--warn:#fbbf24}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif}
a{color:var(--accent);text-decoration:none}
.top{display:flex;align-items:center;gap:10px;padding:12px 16px;border-bottom:1px solid var(--line);background:var(--card)}
.top h1{margin:0;font-size:15px}.top .who{margin-left:auto;font-size:12px;color:var(--muted);display:flex;gap:10px}
.wrap{padding:14px 16px 40px;display:flex;flex-direction:column;gap:12px}
.bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;font-size:12px;color:var(--muted)}
select,input[type=date]{background:var(--card);color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:6px 8px;font:inherit}
.chip{border:1px solid var(--line);background:var(--card);color:var(--ink);border-radius:999px;padding:4px 10px;font-size:11.5px}
.chip[aria-current="true"]{border-color:var(--accent);color:var(--accent)}
.legend{display:flex;gap:16px;flex-wrap:wrap;font-size:12px}
.legend span{display:inline-flex;align-items:center;gap:6px}
.dot{width:10px;height:10px;border-radius:3px;display:inline-block}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px 14px}
.card h2{margin:0 0 10px;font-size:12px;text-transform:uppercase;letter-spacing:.03em;display:flex;justify-content:space-between}
table{border-collapse:collapse;font-size:12px;width:100%}
th{position:sticky;top:0;background:var(--card);text-align:left;color:var(--muted);font-size:10.5px;text-transform:uppercase;letter-spacing:.04em;padding:7px 8px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:6px 8px;border-bottom:1px solid var(--line)}
.num{text-align:right;font-variant-numeric:tabular-nums}
tr.region td{font-weight:700;background:color-mix(in srgb, var(--card) 85%, var(--ink) 6%)}
.scroll{max-height:520px;overflow:auto}
.scrollx{overflow:auto}
.muted{color:var(--muted)}
.st-POTENTIAL{color:var(--muted);font-weight:700}
.st-NEGOTIATION{color:var(--warn);font-weight:700}
.st-CONFIRMED{color:var(--ok);font-weight:700}
.st-CANCELLED{color:var(--accent);font-weight:700}
.gw{min-width:34px;text-align:center}
.gcell{height:14px;border-radius:3px}
.g-POTENTIAL{background:color-mix(in srgb, var(--ink) 25%, transparent)}
.g-NEGOTIATION{background:var(--warn)}
.g-CONFIRMED{background:var(--ok)}
.g-CANCELLED{background:var(--accent)}
.login{min-height:100vh;display:grid;place-items:center;padding:24px}
.login .box{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:22px;width:100%;max-width:340px}
.login h1{margin:0 0 4px;font-size:16px}.login p{margin:0 0 14px;color:var(--muted);font-size:12px}
.login input{width:100%;padding:9px 10px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--ink);font:inherit;margin-bottom:10px}
.login button{width:100%;padding:10px;border:0;border-radius:8px;background:var(--accent);color:#fff;font:inherit;font-weight:600;cursor:pointer}
.err{color:var(--accent);font-size:12.5px;margin-top:8px}
"""


def esc(v) -> str:
    return html.escape(str(v if v is not None else ""))


CHANGE_PW_PAGE = """<!DOCTYPE html><html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ganti Password</title><style>
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f6f6f7;font:14px/1.5 "Segoe UI",system-ui,sans-serif;color:#16171a}}
.card{{background:#fff;border:1px solid #e4e4e7;border-radius:10px;padding:28px;width:min(420px,92vw);box-shadow:0 4px 14px rgba(0,0,0,.06)}}
h1{{font-size:16px;margin:0 0 4px}} .sub{{font-size:11px;color:#6b7280;margin:0}}
label{{display:block;font-size:11px;font-weight:600;margin:12px 0 4px}}
input{{width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px}}
button{{width:100%;margin-top:18px;padding:11px;background:#c7141a;color:#fff;border:0;border-radius:8px;font-size:14px;font-weight:600;cursor:pointer}}
.err{{color:#991b1b;font-size:12px;margin-top:10px}}</style></head><body>
<form class="card" method="post" action="__BASE__/change-password">
<h1>Ganti Password</h1><p class="sub">Password baru: 6-64 karakter. Berlaku di semua app Matahari.</p>
<label>Password saat ini</label><input name="current" type="password" autocomplete="current-password" required>
<label>Password baru</label><input name="new" type="password" minlength="6" maxlength="64" autocomplete="new-password" required>
<label>Konfirmasi password baru</label><input name="confirm" type="password" autocomplete="new-password" required>
<p class="err">__ERR__</p>
<button type="submit">Simpan Password Baru</button>
</form></body></html>"""


def sb_set_password(nik: str, new_pw: str) -> bool:
    """FEAT-AUTH-SHA256: tulis sha256hex(new) ke core_employee_master (independen, tanpa portal)."""
    if not SB_URL or not SB_KEY:
        return False
    url = f"{SB_URL}/rest/v1/core_employee_master?ID=eq." + urllib.parse.quote(str(nik).strip().upper())
    payload = json.dumps({"Password": hashlib.sha256(new_pw.encode("utf-8")).hexdigest()}).encode()
    req = urllib.request.Request(url, data=payload, method="PATCH", headers={
        "apikey": SB_KEY, "Authorization": f"Bearer {SB_KEY}",
        "Content-Type": "application/json", "Prefer": "return=minimal"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp.read()
        return True
    except Exception:
        return False


def check_current_password(nik: str, cur: str) -> bool:
    """Cocokkan password saat ini terhadap stored (plaintext warisan ATAU sha256hex)."""
    rows = sb_get("core_employee_master", {
        "select": "Password", "ID": f"eq.{str(nik).strip().upper()}", "limit": 1})
    stored = str((rows or [{}])[0].get("Password") or "")
    if not stored or not cur:
        return False
    d = hashlib.sha256(cur.encode("utf-8")).hexdigest()
    return hmac.compare_digest(stored, cur) or hmac.compare_digest(stored.lower(), d)


def page_login(error: str = "", theme: str = "") -> str:
    err = f'<p class="err">{esc(error)}</p>' if error else ""
    return f"""<!DOCTYPE html><html lang="id"{f' data-theme="{theme}"' if theme else ''}><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Bazaar Dashboard — Masuk</title>
<style>{CSS}</style></head><body><div class="login"><form class="box" method="post" action="{BASE}/login">
<h1>Bazaar Calendar</h1><p>Planner bazaar. Masuk dengan NIK dan PIN.</p>
<input name="nik" placeholder="NIK" autocomplete="username" required>
<input name="pin" type="password" placeholder="Password" autocomplete="current-password" required>
<button type="submit">Masuk</button>{err}</form></div></body></html>"""


def render(v: dict, profile: dict, embed: bool, theme: str = "") -> str:
    def link(**kw):
        p = {"preset": v["preset"], "status": "" if v["status"] == "ALL" else v["status"],
             "store": "" if v["sel"] == "ALL" else v["sel"], "embed": "1" if embed else ""}
        p.update(kw)
        return BASE + "/?" + urllib.parse.urlencode({k: x for k, x in p.items() if x})

    preset_chips = "".join(
        f'<a class="chip" aria-current="{str(v["preset"] == k).lower()}" href="{link(preset=k)}">{esc(lab)}</a>'
        for k, lab in PRESETS.items())
    status_sel = "".join(f'<option value="{s}"{" selected" if v["status"] == s else ""}>{s}</option>'
                         for s in ("ALL",) + STATUSES)
    store_sel = "".join(f'<option value="{esc(c)}"{" selected" if v["sel"] == c else ""}>{esc(c)}</option>'
                        for c in v["allowed"])

    legend = "".join(
        f'<span><i class="dot g-{s}"></i>{s.title()} <b>{v["counts"][s]}</b></span>' for s in STATUSES)

    summary_rows = "".join(
        f'<tr><td>{esc(r["code"])}</td><td class="num"><b>{r["total"]}</b></td>'
        f'<td class="num">{r["POTENTIAL"]}</td><td class="num">{r["NEGOTIATION"]}</td>'
        f'<td class="num">{r["CONFIRMED"]}</td><td class="num">{r["CANCELLED"]}</td></tr>'
        for r in v["summary"])
    reg = v["region"]
    summary_rows += (f'<tr class="region"><td>REGION Jakarta 4</td><td class="num">{reg["total"]}</td>'
                     f'<td class="num">{reg["POTENTIAL"]}</td><td class="num">{reg["NEGOTIATION"]}</td>'
                     f'<td class="num">{reg["CONFIRMED"]}</td><td class="num">{reg["CANCELLED"]}</td></tr>')

    head_weeks = "".join(f'<th class="gw">{esc(w)}</th>' for w in v["weeks"])
    gantt_rows = "".join(
        f'<tr><td>{esc(r["store"])}</td><td>{esc(r["name"])}</td>'
        f'<td class="st-{r["status"]}">{esc(r["status"])}</td>'
        + "".join(f'<td class="gw"><div class="gcell g-{c}" title="{esc(c)}"></div></td>' if c else '<td class="gw"></td>'
                  for c in r["cells"]) + "</tr>"
        for r in v["gantt"])

    top = "" if embed else (f'<div class="top"><h1>Kalender Bazaar</h1><span class="who">'
                            f'{esc(profile.get("name"))} · {esc(profile.get("role"))}'
                            f'<a href="{BASE}/logout">Keluar</a></span></div>')
    refresh = '<meta http-equiv="refresh" content="120">' if embed else ""
    return f"""<!DOCTYPE html><html lang="id"{f' data-theme="{theme}"' if theme else ''}><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">{refresh}<title>Bazaar planner</title>
<style>{CSS}</style></head><body>{top}
<div class="wrap">
<div class="bar">{preset_chips}</div>
<div class="bar">
  <form method="get" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
    <input type="hidden" name="preset" value="{esc(v["preset"])}">
    {'<input type="hidden" name="embed" value="1">' if embed else ''}
    <span>FROM</span><input type="date" name="from" value="{esc(v["from"])}">
    <span>TO</span><input type="date" name="to" value="{esc(v["to"])}">
    <select name="store" onchange="this.form.submit()"><option value="">All store</option>{store_sel}</select>
    <select name="status" onchange="this.form.submit()">{status_sel}</select>
    <button class="chip" type="submit">Terapkan</button>
  </form>
</div>
<div class="legend">{legend}</div>
<div class="card"><h2>SUMMARY <span class="muted" style="font-weight:400">{v["total"]} event</span></h2>
<div class="scroll"><table><thead><tr><th>Summary</th><th class="num">Total</th><th class="num">Potential</th>
<th class="num">Negotiation</th><th class="num">Confirmed</th><th class="num">Cancelled</th></tr></thead>
<tbody>{summary_rows or '<tr><td class="muted">Tidak ada event pada filter ini.</td></tr>'}</tbody></table></div></div>
<div class="card"><h2>STORE / EVENT <span class="muted" style="font-weight:400">minggu</span></h2>
<div class="scrollx"><table><thead><tr><th>Store</th><th>Event</th><th>Status</th>{head_weeks}</tr></thead>
<tbody>{gantt_rows or '<tr><td class="muted">Tidak ada event pada periode ini.</td></tr>'}</tbody></table></div></div>
<p class="muted" style="font-size:11px">Sumber: Postgres <code>bazaar</code> (<code>bazaar_event</code>,
<code>bazaar_location</code>). Tambah/ubah event tetap di app asli.</p>
</div></body></html>"""


# ---------------------------------------------------------------------- handler
class Handler(BaseHTTPRequestHandler):
    server_version = "BazaarDash/1.0"
    protocol_version = "HTTP/1.1"

    def _cookies(self) -> dict:
        out = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = v.strip()
        return out

    def _user(self) -> dict | None:
        return verify_session(self._cookies().get(COOKIE))

    def _theme(self) -> str:
        mode = (self._cookies().get("ph_theme") or "").lower()
        return mode if mode in ("dark", "light") else ""

    def _send(self, code: int, body: bytes, ctype: str,
              headers: dict | list | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        pairs = (list(headers.items()) if isinstance(headers, dict)
                 else list(headers or []))
        for k, val in pairs:
            self.send_header(k, val)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _html(self, code: int, text: str, headers: dict | None = None) -> None:
        self._send(code, text.encode("utf-8"), "text/html; charset=utf-8", headers)

    def _json(self, code: int, obj) -> None:
        self._send(code, json.dumps(obj).encode(), "application/json; charset=utf-8")

    def _redirect(self, loc: str, headers: dict | list | None = None) -> None:
        pairs = [("Location", loc)]
        if headers:
            pairs += (list(headers.items()) if isinstance(headers, dict) else list(headers))
        self._send(303, b"", "text/plain; charset=utf-8", pairs)

    def _sec(self) -> bool:
        return (self.headers.get("X-Forwarded-Proto") or "").lower() == "https"

    def _host(self) -> str:
        return self.headers.get("Host") or ""

    def _mds_clear(self) -> list:
        """FEAT-025: sapu kuki bersama — logout / sso-gagal (anti-loop bootstrap)."""
        return mds.headers(clear=True, host=self._host(), secure=self._sec())

    def _mds_user(self) -> dict | None:
        """Kuki bersama -> profil segar dari master (is_active). None bila invalid."""
        data = mds.read(self._cookies().get(mds.MDS_COOKIE))
        if not data:
            return None
        try:
            profile = profile_for_nik(str(data["nik"]))
        except RuntimeError:
            return None
        if not profile:
            return None
        return {"nik": str(profile.get("nik") or data["nik"]),
                "name": str(profile.get("name") or ""), "role": str(profile.get("role") or ""),
                "store": str(profile.get("store") or "")}

    def _cookie(self, token: str | None, mds_user: dict | None = None,
                clear_mds: bool = False) -> list:
        bits = [f"{COOKIE}={token or ''}", "Path=/", "HttpOnly", "SameSite=Lax",
                f"Max-Age={SESSION_TTL if token else 0}"]
        if self._sec():
            bits.append("Secure")
        out = [("Set-Cookie", "; ".join(bits))]
        out += mds.headers(user=mds_user, clear=clear_mds, host=self._host(), secure=self._sec())
        return out

    def _path(self) -> tuple[str, dict]:
        parts = urllib.parse.urlsplit(self.path)
        path = parts.path
        if BASE and path.startswith(BASE):
            path = path[len(BASE):] or "/"
        return path, urllib.parse.parse_qs(parts.query)

    def do_GET(self) -> None:  # noqa: N802
        path, qs = self._path()
        one = lambda k, d="": (qs.get(k) or [d])[0]
        embed = one("embed") == "1"

        if path == "/health":
            try:
                n = len(db_events())
                return self._json(200, {"status": "ok", "events": n, "base": BASE})
            except Exception as exc:  # noqa: BLE001
                return self._json(503, {"status": "db-error", "error": str(exc)[:120]})
        if path == "/sso":
            data = read_sso(one("token"))
            if not data:
                # token handoff portal (90 dtk) basi — JANGAN sapu kuki bersama 12 jam
                return self._redirect(f"{BASE}/login")
            try:
                profile = profile_for_nik(str(data["nik"]))
            except Exception:
                profile = None
            if not profile:
                return self._redirect(f"{BASE}/login")
            target = one("next", f"{BASE}/")
            if not target.startswith("/") or target.startswith("//"):
                target = f"{BASE}/"
            return self._redirect(target, self._cookie(sign_session(profile), mds_user=profile))
        if path == "/change-password":
            return self._html(200, CHANGE_PW_PAGE.replace("__BASE__", BASE))

        if path == "/login":
            if self._user():
                return self._redirect(f"{BASE}/")
            _u = self._mds_user()  # FEAT-025: login sekali, masuk semua app
            if _u:
                return self._redirect(f"{BASE}/", self._cookie(sign_session(_u), mds_user=_u))
            return self._html(200, page_login(theme=self._theme()))
        if path == "/logout":
            return self._redirect(f"{BASE}/login", self._cookie(None, clear_mds=True))

        user = self._user()
        if not user:
            return self._redirect(f"{BASE}/login")
        if path != "/":
            return self._send(404, b"not found", "text/plain; charset=utf-8")
        try:
            view = build_view(user, db_events(), qs)
        except Exception as exc:  # noqa: BLE001
            return self._html(503, page_login(f"Data tidak bisa dimuat: {exc}", self._theme()))
        return self._html(200, render(view, user, embed, self._theme()))

    def do_POST(self) -> None:  # noqa: N802
        path, _ = self._path()
        if path not in ("/login", "/change-password"):
            return self._send(404, b"not found", "text/plain; charset=utf-8")
        try:
            length = min(int(self.headers.get("Content-Length") or 0), MAX_BODY)
        except ValueError:
            length = 0
        form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8", "replace") if length else "")

        if path == "/change-password":
            cur = (form.get("current") or [""])[0]
            nw = (form.get("new") or [""])[0].strip()
            cf = (form.get("confirm") or [""])[0].strip()
            nik = (form.get("nik") or [""])[0].strip()
            err = ""
            if len(nw) < 6 or len(nw) > 64:
                err = "Password harus 6-64 karakter."
            elif nw not in (cf,):
                err = "Konfirmasi password tidak sama."
            elif nw in ("1234",):
                err = "Password baru tidak boleh PIN default."
            elif not check_current_password(nik, cur):
                err = "Password saat ini salah."
            elif not sb_set_password(nik, nw):
                err = "Gagal menyimpan ke cloud."
            if err:
                return self._html(400, CHANGE_PW_PAGE.replace("__BASE__", BASE).replace("__ERR__", err))
            u = self._user()
            if u:
                return self._redirect(BASE + "/", self._cookie(
                    sign_session(dict(u, must_change=False)), mds_user=dict(u, must_change=False)))
            return self._redirect(BASE + "/login")
        try:
            user, err = verify_pin((form.get("nik") or [""])[0], (form.get("pin") or [""])[0])
        except Exception as exc:  # noqa: BLE001
            return self._html(503, page_login(f"Master data tidak terjangkau: {exc}", self._theme()))
        if not user:
            return self._html(429 if "Terlalu banyak" in err else 401, page_login(err, self._theme()))
        if (form.get("pin") or [""])[0] in ("1234",):
            # FEAT-AUTH-SHA256: wajib ganti PIN default (halaman mandiri)
            return self._redirect(BASE + "/change-password", self._mds_clear())
        return self._redirect(f"{BASE}/", self._cookie(sign_session(user), mds_user=user))

    def log_message(self, fmt: str, *args) -> None:
        path = urllib.parse.urlsplit(self.path).path if hasattr(self, "path") else "-"
        print(f'{self.address_string()} {self.command} {path} {args[1] if len(args) > 1 else ""}'.strip(), flush=True)


class Server(ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = True


def main() -> int:
    try:
        srv = Server((HOST, PORT), Handler)
    except OSError as exc:
        print(f"FATAL: {HOST}:{PORT} — {exc}", flush=True)
        return 1
    print(f"bazaar-dashboard on http://{HOST}:{PORT}{BASE or '/'}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
