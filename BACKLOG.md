# BACKLOG — bazaar-dashboard

Planner Bazaar versi **native** (bukan iframe), read-only. Sumber: Postgres lokal `bazaar` :5433
(`bazaar_event` join `bazaar_location`), **dijalankan dengan venv bazaar** (psycopg).
Publik: `https://control.mataharijakarta.cloud/bazaar` (portal proxy `/bazaar/*` → `127.0.0.1:8098`, `APP_BASE=/bazaar`).
Login: SSO portal (`/bazaar/sso`) + fallback NIK/PIN. Tema ikut cookie `ph_theme`, auto-refresh 120 dtk saat embed.

| ID | Judul | Status | Catatan |
|---|---|---|---|
| **FEAT-001** | Halaman native: preset (1 month back/3 forward, This quarter, Next 6 months, All), filter from/to/store/status, legenda 4 status, tabel SUMMARY per store + baris REGION, gantt-lite per minggu | ✅ Done (7 Des 2026) | angka = planner asli (dibandingkan langsung dengan `DATA.events` app asli) |
| **FEAT-002** | Mode Gantt/Month/Week/Day + zoom + collapse group | ⬜ Backlog | app asli punya 4 mode; native baru mode minggu |
| **FEAT-003** | Summary per **lokasi** (app asli menggabungkan nama lokasi sama jadi satu baris) dan klik event → detail | ⬜ Backlog | |

## Angka (dibuktikan sama, 7 Des 2026)

- Preset default (`-30` .. `+90` hari), overlap `start_date <= to AND end_date >= from` — sama dengan
  `setRange('default')` + filter di `planner.html`.
- Hasil app native: **Potential 7 · Negotiation 20 · Confirmed 21 · Cancelled 1 = 49 event**.
- Hasil app asli (dibaca dari `const DATA={...}` di `/planner`, dihitung dengan aturan yang sama):
  **7 / 20 / 21 / 1 = 49**. `count(*)` di Postgres untuk window itu juga 49.
- Catatan: angka 6/16/20/1=37 di screenshot lama sudah usang — data bazaar berubah (169 event sekarang).

## Jebakan

- Query app asli memakai **INNER JOIN** `bazaar_location`; event tanpa lokasi tidak pernah tampil.
- `week_number`/tanggal bazaar berupa `date`, bukan timestamp; window dihitung terhadap `start_date`/`end_date`.
- App harus dijalankan dengan `bazaar-calendar/.venv/Scripts/python.exe` (psycopg), bukan python global.

| FEAT-004 | SSO kuki bersama: bootstrap /login + terbit login/cp/sso + sapu logout (mds_sso.py). | Done (18 Des 2026) | e2e 8198 PASS |
