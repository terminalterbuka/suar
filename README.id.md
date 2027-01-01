# Suar

[English](README.md) | Bahasa Indonesia

[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=terminalterbuka_suar&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=terminalterbuka_suar)
[![Security Rating](https://sonarcloud.io/api/project_badges/measure?project=terminalterbuka_suar&metric=security_rating)](https://sonarcloud.io/summary/new_code?id=terminalterbuka_suar)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=terminalterbuka_suar&metric=coverage)](https://sonarcloud.io/summary/new_code?id=terminalterbuka_suar)

**Observe. Access. Operate.**

**Suar** (`v3.0.0`) adalah konsol operasi server Linux *agentless* berbasis SSH — *Observe, Access, dan Operate* seluruh armada server Anda dari satu binary Go ringan + antarmuka SvelteKit yang didukung PostgreSQL. Tidak ada agen atau paket tambahan yang perlu dipasang di server target, sehingga permukaan serangan tetap minimal sambil menyatukan pemantauan, operasi insiden, OIDC/SSO, terminal, editor berkas, log, runbook, MCP Server v2, dan cadangan terenkripsi.

<a href="https://suar.terminalterbuka.com"><img src="https://suar.terminalterbuka.com/media/hero-fleet.webp" alt="Ringkasan Armada Suar v3.0.0" /></a>

> **Jelajahi Suar lebih lanjut:** Kunjungi [suar.terminalterbuka.com](https://suar.terminalterbuka.com) untuk video demo, tur tangkapan layar lengkap `v3.0.0`, dan MCP v2 Scope Explorer interaktif.

---

## Fitur Utama

- **Jendela Pemeliharaan Terjadwal & Pengecualian SLA (`/alerts`):** Jadwalkan pemeliharaan sekali jalan (`one_time`) maupun berulang dengan ekspresi cron 5-kolom dalam zona waktu IANA (aman terhadap transisi tengah malam dan DST), redam notifikasi alert secara otomatis selama pemeliharaan, kecualikan *downtime* terencana dari perhitungan Uptime SLA `24h`/`7d`/`30d` (`maintenance_excluded_seconds`), serta tampilkan lencana *Quiet Fleet* `In Maintenance` di Fleet Overview dan Server Detail.
- **Auto-Forensics Snapshot & Postmortem Insiden (`/alerts`):** Memicu pengambilan snapshot diagnostik SSH *read-only* secara otomatis dan terbatas (`uptime`/load, proses CPU/memori teratas, `free`/`df`, `ss`/galat kernel terbaru; batas waktu 10 detik, batas ketat 32 KiB UTF-8) saat transisi alert `OK → Firing`, meninjau snapshot yang dapat dilipat bersama catatan postmortem `draft`/`final`, dan mengekspor laporan postmortem Markdown (`.md`).
- **Kanal Alert Natif `ntfy` & `SMTP` + Routing Alert Berbasis Prioritas (`/alerts`):** Kirim notifikasi melalui Telegram, Webhook, `ntfy` natif pure-Go (autentikasi Bearer/Basic/None, pemetaan prioritas keparahan), dan `SMTP` pure-Go (`STARTTLS`/`SMTPS`/`None`) — seluruhnya menggunakan `SafeDialer` anti-SSRF dengan kredensial terenkripsi, tombol **Send Test**, aturan routing prioritas berbasis keparahan dan grup server (tetap mendukung perilaku lama saat belum ada aturan aktif), serta kompatibilitas penuh re-enkripsi lintas host di `.suarbak`.
- **Autentikasi OIDC / SSO (`/settings` & `/login`):** *Single sign-on* melalui `coreos/go-oidc/v3` dengan PKCE `S256`, verifikasi `state`/`nonce` sekali pakai, discovery/JWKS/pertukaran token lewat `SafeDialer`, pemetaan grup OIDC ke peran dan `ScopeFilter` secara *fail-closed*, uji discovery langsung, serta opsi menonaktifkan login kata sandi lokal dengan tetap mempertahankan akses *break-glass* bagi admin bootstrap utama.
- **Pusat Notifikasi Dalam Aplikasi, Feed SSE Langsung & *What's New* Luring:** `NotificationBell` *real-time* terisolasi RBAC, tumpukan toast langsung, dan judul tab jumlah belum dibaca berbasis Server-Sent Events (`GET /api/v1/events`) dengan deduplikasi multi-tab `BroadcastChannel`, Notifikasi Desktop Browser opsional (HTTPS/`localhost`), bunyi peringatan Web Audio API tanpa aset eksternal (bekerja di LAN HTTP dengan jeda anti-badai 6 detik), kontrol audio/notifikasi di `/radar` layar penuh, modal **What's New** luring pasca-pembaruan, serta pemeriksa pembaruan admin ter-cache (`SUAR_UPDATE_CHECK=false` untuk lingkungan *air-gapped*).
- **MCP Server v2 (`POST /api/mcp`):** Nonaktif secara bawaan (`SUAR_MCP_ENABLED=false`). Menyediakan **28 tool** dalam **6 scope granular** (`observability:read` bawaan termasuk `get_approval_status` + 5 scope opsional: `logs:read`, `triage:run`, `alerts:manage`, `maintenance:manage`, `runbooks:execute`) dengan kunci ganda `runbooks.mcp_allowed` khusus admin, guardrail HITL per token `approval_mode` (`none`/`mutating_only`/`all_exec`) dan `max_blast_radius`, penegakan RBAC/`ScopeFilter` langsung, audit *fail-closed* `audit_events.source='mcp'`, dan garis merah keamanan permanen — lihat [docs/MCP.md](docs/MCP.md).
- **Fleet Radar (`/radar`):** Tampilan topologi radar SVG polar *real-time* berbasis satu query CTE `GET /api/v1/radar/snapshot` (tanpa N+1, terisolasi `ScopeFilter`), cincin konsentris `Latency` (logaritmik) & `Pressure`, sektor grup dinamis, anti-tumpuk deterministik, pengelompokan otomatis untuk armada padat, sapuan radar CSS murni, Quick Inspector (sparkline latensi SSH 15m & alert aktif), pil ringkasan interaktif, mode **NOC Fullscreen** dengan kontrol audio/notifikasi, serta dukungan mode Terang/Gelap.
- **Pemantauan Daya (Watt) & Energi (kWh) Agentless:** Pengukuran daya multi-sumber murni *read-only* (`IPMI` DCMI/SDR, `UPS` NUT/`apcaccess`, Linux `hwmon`, Intel/AMD `RAPL`, atau estimasi TDP dari `Idle Watts` / `Max TDP Watts`), akumulasi energi `kWh` `24h`/`7d`/`30d`, total daya & energi armada, dan grafik tren `Power Draw`.
- **Rantai SSH Jump Host Opsional (hingga 5 Hop):** Akses server di jaringan privat secara transparan melalui rantai jump host eksplisit untuk pemantauan, WebSSH, SFTP, kontrol runtime, log, runbook, dan pemindaian *host key* — lengkap dengan pelaporan galat per-hop, penutupan berurutan terbalik, dan perlindungan dependensi `ON DELETE RESTRICT`.
- **Organisasi Server & Scoped RBAC:** Kelola server dengan Grup & Tag, **Aksi Massal Server** (`/servers`: snooze, visibilitas armada, grup, tag, hapus dengan RBAC menyeluruh dan audit *fail-closed*), serta pembatasan visibilitas operator/viewer berbasis `ScopeFilter` di seluruh endpoint dan tampilan.
- **Ringkasan Armada & Observabilitas `/proc` Mendalam:** Rincian CPU (`User`, `System`, `Iowait`, `IRQ`, `Other`), RAM, Disk, Load Average beserta metrik antrean `sar -q` (`runq-sz`, `plist-sz`, `blocked`), throughput & error jaringan `RX`/`TX`, pemantauan suhu perangkat keras `/sys` (`hwmon`/`thermal_zone`), kartu `Power & Energy Usage` otomatis tersembunyi di VPS tanpa sensor daya, pin kartu per-server, grafik layar penuh, tampilan inventaris `List`/`Grid`, dan filter tersinkronisasi URL.
- **Diagnostik & Triase Keamanan + Laporan Terjadwal:** Jalankan pemeriksaan *read-only* non-root (`dmesg`, anomali/bruteforce SSH, `failed_services` systemd) secara langsung dari tab **Diagnostics & Triage** atau melalui **Scheduled Reports** (`/alerts`) dengan jadwal harian zona waktu IANA dan ringkasan konsolidasi ke Telegram/Webhook.
- **Terminal WebSSH Interaktif & Workspace (`/terminal`):** Terminal PTY xterm.js multi-tab lewat WebSocket (hingga 8 sesi bersamaan per pengguna) dengan **Terminal Workspace** (pemilih server, tata letak split 2-pane desktop, Quick Connect `Ctrl+Shift+K`, pindah tab `Alt+1–8`, dan **SFTP Drawer** yang dapat dilipat), validasi `Origin` ketat, keepalive, serta audit buka/tutup *fail-closed*.
- **Manajer Berkas SFTP & Editor Inline:** Jelajah direktori, unggah/unduh, mkdir/ubah nama/hapus, dan editor teks/konfigurasi bawaan (batas 1 MiB, perlindungan biner/UTF-8, dan pemeriksaan konflik).
- **Inspektor Runtime & Log (> 7 Hari):** Pantau dan kendalikan unit `systemd` serta kontainer Docker/Podman, telusuri/live-tail log `journald` dan kontainer, query rentang `14d`/`30d` atau `since`/`until`, serta baca arsip log host terrotasi (`.gz` maupun teks biasa) sesuai daftar izin aman.
- **Pembaruan Paket OS & Lencana Reboot:** Deteksi murni *read-only* atas pembaruan tertunda, pembaruan keamanan, dan status perlu reboot di `apt`, `dnf`/`yum`, dan `apk` tanpa memodifikasi cache paket remote.
- **Fleet Runbooks & Penjadwalan:** Eksekusi skrip berparameter ke banyak server dengan status langsung dan keluaran terbatas, dilengkapi jadwal sekali jalan & cron 5-kolom (zona waktu IANA `tzdata`), penguncian lease PostgreSQL, kebijakan anti-tumpang tindih & *misfire*, serta mode scope `inherit`/`override`.
- **Audit Hardening Linux Agentless, Security Drift, Peta `authorized_keys`, Persistence Watch, Auth/Login Watch & JIT/HITL Approvals (`/security`):** Auditor SSH POSIX 16-cek murni *read-only* (`128 KiB`, timeout `15s`) ditambah **Auth & Login Anomaly Watch** tiap 15 menit (`64 KiB`, timeout `10s`, nol kebocoran mistyped password) lintas Debian/Ubuntu, RHEL/Alma/Rocky, Alpine/BusyBox, dan WHM/CloudLinux (`ufw`/`firewalld`/`nftables`/`iptables`/`csf`, serta pemantauan guard `Fail2ban`/`CrowdSec`/`CSF-LFD`) dengan skor `0–100` / grade `A`–`F`, cakupan `restricted` non-root, waiver, pelacakan `reboot_required_since` & kernel, deteksi *drift* postur & port publik, inventaris `authorized_keys` & katalog kunci `Trusted`/`Revoked`, Persistence Watch (`ld.so.preload`, `cron`, `systemd`, startup), deteksi IP login baru / user Linux baru / degradasi guard dengan `Acknowledge & Trust` dan **Trusted CIDRs** armada, **Just-in-Time (JIT) Break-Glass Access** (WebSSH, SFTP write, Runbooks dengan pemutusan sesi WebSSH seketika saat dicabut dan Solo-Admin Anti-Lockout) serta **Human-in-the-Loop (HITL) Approvals** untuk Runbooks & MCP Server v2 (review Four-Eyes sesi manusia, verifikasi digest SHA-256 anti-TOCTOU, deep-link SSE), tampilan `/security` (6 tab) & `/servers/{id}?tab=security` terisolasi `ScopeFilter`, serta alerting keamanan khusus.
- **Active Endpoint Probes, Audit Keamanan & Sertifikat TLS (`/probes`):** Pemeriksaan aktif `HTTP`, `HTTPS`, `TLS`, dan `TCP` melalui `SafeDialer` anti-SSRF 5 lapis, audit keamanan TLS & 7 header HTTP pasif tanpa extra RTT (`off`/`passive`/`full` dengan pemeriksaan aktif Legacy TLS 1.0/1.1 opsional, penilaian `0–100` / grade `A`–`F`, deteksi *drift* & *Accept as Baseline*), rollup Service SLA bergulir `24h`/`7d`/`30d` (dengan pengecualian jendela pemeliharaan), kontrol *Pause/Resume*, metadata kedaluwarsa & rantai x509, `HeartbeatStrip` 20 batang, *Check now* dengan batas laju, serta 25 kondisi alert biner dan metrik (termasuk `server_auth_anomaly`, `server_auth_failed_spike`, `server_security_posture_low`, `server_security_patches_overdue`, `server_security_drift`, `server_persistence_changed`, `probe_security_drift`, `probe_tls_weak`, `public_port_drift`, `firewall_inactive`, `zfs_degraded`, `raid_degraded`, `smart_failing`, `probe_down`, `tls_expiring`, `service_down`, `disk_inode`, Network `RX`/`TX`, dan `Temperature high (°C)`).
- **Kesehatan Penyimpanan Agentless (`ZFS`, `mdadm`, `SMART`/`NVMe`):** Telemetri penyimpanan *read-only* via sesi SSH utama (mendukung jump host berlapis), parser multi-distro (`smartctl -j` + fallback teks, `nvme smart-log`, `/proc/mdstat`, `zpool`), perlindungan `-n standby` HDD, penyaringan disk virtual pada VPS, penjadwal lambat khusus (`SUAR_STORAGE_POLL_INTERVAL` / `SUAR_STORAGE_CONCURRENCY`), serta panduan `/etc/sudoers.d/suar-storage`.
- **Eksposur Jaringan & Postur Firewall Agentless (`ss`/`netstat`, `ufw`, `firewalld`, `nftables`, `iptables`):** Inventaris soket *listening* dengan klasifikasi 4-cakupan (`wildcard`, `public`, `private` termasuk CGNAT `100.64.0.0/10`, `loopback`), sorotan port sensitif, baseline otomatis & deteksi *drift*, penjadwal lambat (`SUAR_NETWORK_POLL_INTERVAL` / `SUAR_NETWORK_CONCURRENCY`), editor baseline, dan alert `public_port_drift` / `firewall_inactive`.
- **Pemantauan Inode Disk & Uptime SLA (`24h` / `7d` / `30d`):** Pelacakan inode `df -iP` / `df -i` tanpa *round-trip* SSH tambahan dengan alert `disk_inode`, pencatatan insiden *downtime* otomatis, perhitungan SLA bergulir `24h`/`7d`/`30d` (memperhitungkan pengecualian jendela pemeliharaan), MTTR, dan panel riwayat insiden di Server Detail.
- **Daftar Pantau Layanan & Kontainer (`systemd`, Docker, Podman):** Pemeriksaan kesehatan *read-only* bagi layanan dan kontainer penting dengan validasi daftar izin nama unit, pewarisan grup (`inherit`/`override`), serta alert `service_down`.
- **Snooze Alert Cepat & Sembunyikan dari Armada:** Redam sementara alert server/grup (`30m`, `1h`, `4h`, `24h`, atau *Until cleared*) tanpa menghentikan pemantauan, dan sembunyikan node bastion/standby dari tampilan baku Fleet/Radar tanpa memutus rantai jump host.
- **Cadangan & Pemulihan Konfigurasi Terenkripsi Portabel (`.suarbak`):** Ekspor selektif khusus admin lintas 5 domain (`servers`, `watchlists`, `alerts`, `runbooks`, dan `probes`) serta pemulihan atomik 2 langkah (**Dry-Run Preview → Apply**) dengan enkripsi `Argon2id` + `AES-256-GCM` + `gzip`, AAD terikat header, batas anti-*gzip-bomb* (`10 MiB` mentah / `32 MiB` terdekompresi), re-enkripsi brankas lintas host otomatis (termasuk kanal `ntfy`/`SMTP` dan aturan routing), autentikasi *step-up*, dan generator frasa sandi CSPRNG.
- **Keamanan & Kontrol Akses:** Autentikasi Argon2id, 2FA TOTP dengan kode pemulihan, OIDC/SSO, batas waktu sesi diam (`SUAR_SESSION_IDLE_TIMEOUT`) dengan manajemen sesi aktif mandiri, Scoped RBAC, perlindungan admin bootstrap utama, brankas kredensial SSH AES-256-GCM, kepercayaan *host key* eksplisit, dan log audit yang dapat dicari.

---

## Mulai Cepat (1 Menit)

Suar didistribusikan sebagai satu kontainer aplikasi (`linux/amd64`, kompatibel dengan **Docker** dan **Podman**) bersama `postgres:16-alpine`.

### 1. Buat Berkas `.env`

```bash
cp .env.example .env
# Buat nilai rahasia wajib dengan cepat:
echo "SUAR_POSTGRES_PASSWORD=$(openssl rand -hex 32)"
echo "SUAR_CREDENTIAL_KEY=$(openssl rand -base64 32)"
echo "SUAR_BOOTSTRAP_ADMIN_PASSWORD=$(openssl rand -hex 16)"
```

Tempel nilai yang dihasilkan ke dalam `.env`, lalu atur `SUAR_BOOTSTRAP_ADMIN_USERNAME` dan `SUAR_TRUSTED_ORIGIN` (origin browser persis tanpa garis miring akhir, misalnya `https://suar.example.com`; untuk evaluasi HTTP lokal gunakan `http://127.0.0.1:8080` dan `SUAR_COOKIE_SECURE=false`).

### 2. Jalankan Suar + PostgreSQL

**Opsi A — Bangun lokal dari kode sumber (bawaan di `compose.yaml`):**

```bash
# Docker
docker compose up -d --build

# Podman
podman compose up -d --build
```

**Opsi B — Gunakan image GHCR siap pakai (setelah image rilis dipublikasikan):**

```bash
# Docker
SUAR_IMAGE=ghcr.io/terminalterbuka/suar SUAR_IMAGE_TAG=latest docker compose up -d

# Podman
SUAR_IMAGE=ghcr.io/terminalterbuka/suar SUAR_IMAGE_TAG=latest podman compose up -d
```

**Opsi C — Paket Luring / Air-gapped:**

Buat bundel luring `.tar.gz` mandiri (`compose.yml`, `.env.example`, `SHA256SUMS`, dan arsip image):

```bash
./scripts/pack-offline-release.sh
```

Secara bawaan, Suar berjalan di `127.0.0.1:8080`. Buka <http://127.0.0.1:8080> atau pasang *reverse proxy* TLS di depannya. Migrasi basis data berjalan otomatis saat pertama kali dijalankan.

---

## Contoh Reverse Proxy (TLS + WebSocket)

Pasang *reverse proxy* dengan terminasi TLS di depan `127.0.0.1:8080` agar cookie sesi tetap `Secure` dan koneksi WebSocket WebSSH / Live Logs dapat di-upgrade dengan mulus.

### Caddy

```caddyfile
suar.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

### Nginx (`1.25.1+`)

Tambahkan blok `map` berikut di dalam `http { ... }` pada `/etc/nginx/nginx.conf`:

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}
```

Blok server situs:

```nginx
server {
    listen 80;
    server_name suar.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    http2 on;
    server_name suar.example.com;

    ssl_certificate     /etc/letsencrypt/live/suar.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/suar.example.com/privkey.pem;

    client_max_body_size 64m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;

        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        proxy_set_header Upgrade           $http_upgrade;
        proxy_set_header Connection        $connection_upgrade;
        proxy_read_timeout 3600s;
    }
}
```

> **Server-Sent Events (`/api/v1/events`):** Suar otomatis mengirim header `X-Accel-Buffering: no` untuk aliran notifikasi langsung. Jika Anda memakai konfigurasi Nginx khusus atau reverse proxy lain yang mengabaikan `X-Accel-Buffering`, nonaktifkan buffering respons (`proxy_buffering off;`) dan gunakan `proxy_read_timeout` yang cukup panjang (misalnya `3600s`) agar koneksi SSE tetap stabil.
>
> **Notifikasi Desktop vs. Suara Alert:** Notifikasi Desktop Browser mensyaratkan HTTPS atau `localhost` (kebijakan *Secure Context* browser). Di atas LAN HTTP biasa, Notification Bell dalam aplikasi, toast langsung, dan bunyi peringatan Web Audio API tetap berfungsi sepenuhnya.

---

## Arsitektur Keamanan

- **Agentless & Hanya Koneksi Keluar:** Tidak ada agen di host terkelola dan tidak ada port telemetri masuk yang dibuka di server target; seluruh koneksi diinisiasi keluar oleh Suar.
- **Verifikasi Host Key Multi-Hop *Fail-Closed* Ketat:** Setiap hop pada rantai jump host dan server target wajib melewati verifikasi *host key* SHA-256 tersemat tanpa fallback `InsecureIgnoreHostKey`.
- **Backend Go Aman Memori & SQL Statis:** Batas waktu dan ukuran keluaran SSH yang ketat (`Timeout`/`MaxBytes`), 100% SQL literal statis (tanpa penggabungan string atau `fmt.Sprintf`), serta brankas kredensial terenkripsi AES-256-GCM khusus sisi server yang terikat ke ID server/kunci.
- **Isolasi Browser, SFTP & WebSSH:** Content Security Policy dua lapis (CSP hash waktu-build SvelteKit + header Go `frame-ancestors 'none'` / `/api/*` `default-src 'none'`), unduhan SFTP dipaksa memakai `Content-Disposition: attachment`, `application/octet-stream`, `nosniff`, dan `CSP: sandbox`, serta WebSSH `xterm.js` tanpa `WebLinksAddon`, `ClipboardAddon`, maupun handler OSC 52.
- **Penjaga Keluar Anti-SSRF:** Active Endpoint Probes, Pengirim Alert (Telegram/Webhook/`ntfy`/`SMTP`), dan klien discovery/JWKS/token OIDC menggunakan `SafeDialer` / `http.Transport` khusus (`Proxy: nil`), pinning DNS dengan validasi IP pada `Control` saat dial melawan DNS rebinding, batas waktu ketat, pembacaan respons terbatas, dan pengendalian redirect ketat.
- **Autentikasi Step-Up & Pembatasan Laju Operasi Berdampak Tinggi:** Ekspor dan pemulihan `.suarbak` khusus admin mensyaratkan autentikasi *step-up* (kata sandi admin saat ini + TOTP dengan anti-replay `last_used_step` saat 2FA aktif) di balik pembatasan laju per admin (`5 req/min`), konkurensi terbatas (`maks 2` operasi paralel), `Cache-Control: no-store`, dan `X-Content-Type-Options: nosniff`.
- **Kontainer Non-Root Minimal & Isolasi Jaringan:** Dibangun di atas `gcr.io/distroless/static-debian12:nonroot` (`USER 65532:65532`, tanpa shell) dengan `read_only: true`, tmpfs `/tmp`, `cap_drop: [ALL]`, `no-new-privileges:true`, dan PostgreSQL di jaringan bridge internal khusus (`suar-internal`).
- **Praktik Terbaik Operator:** Gunakan kunci SSH unik per server atau tingkatan, aktifkan 2FA TOTP pada akun admin, dan terapkan aturan firewall satu arah (hanya Suar → SSH target; blokir target → Web UI/DB Suar).

### Panduan Referensi & Operasional

- **Kolektor Murni Read-Only:** Pemantauan terjadwal (`/proc/stat`, `/proc/loadavg`, `/proc/net/route` + `/proc/net/dev`, serta sensor suhu `/sys/class/hwmon` / `/sys/class/thermal` — tanpa root, `sysstat`, `iproute2`, atau `lm-sensors`) dan pemeriksaan pembaruan OS hanya membaca status lokal tanpa pernah menjalankan `apt-get update`, `dnf makecache`, atau `sudo`; inspeksi log host terrotasi divalidasi dengan daftar izin waktu-kompilasi dan pemeriksaan *symlink escape*, serta modul triase diagnostik (`dmesg`, `bruteforce`, `failed_services`) otomatis melandai ke `restricted` disertai panduan *least-privilege*.
- **MCP Server v2 Opsional:** Nonaktif secara bawaan (`SUAR_MCP_ENABLED=false`). Saat diaktifkan, menyediakan 27 tool terkelola dalam 6 scope granular (`observability:read` bawaan *read-only* + 5 scope opsional: `logs:read`, `triage:run`, `alerts:manage`, `maintenance:manage`, `runbooks:execute`), isolasi token `suar_mcp_` dua arah, kunci ganda `runbooks.mcp_allowed` khusus admin, Scoped RBAC langsung, pembatasan laju per token, audit *fail-closed* `source='mcp'`, dan garis merah permanen yang mengecualikan WebSSH, Vault, `.suarbak`, manajemen pengguna/OIDC, dan penghapusan server — lihat [docs/MCP.md](docs/MCP.md).
- **Model Keamanan SSH & Pengguna Least-Privilege:** Lihat [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) untuk model ancaman *agentless*, konfigurasi `suar-mon` (`restrict,no-pty`, akses IPMI/RAPL granular, pemisahan profil operasional), serta batas waktu sesi diam (`SUAR_SESSION_TTL` / `SUAR_SESSION_IDLE_TIMEOUT`) & kontrol sesi aktif.
- **Panduan Operator & Pemecahan Masalah:** Lihat [docs/OPERATOR_GUIDE.md](docs/OPERATOR_GUIDE.md) untuk definisi status/kesegaran armada, lencana pembaruan OS, remediasi triase `Restricted`, pemantauan daya perangkat keras vs. TDP, semantik `Network Errors`, serta pemecahan masalah WebSocket lokal/reverse-proxy.
- **Pelaporan Kerentanan:** Lihat [SECURITY.md](SECURITY.md) — harap laporkan celah keamanan melalui GitHub Private Vulnerability Reporting.

### Variabel Lingkungan Endpoint Probes & Pemantauan

| Variabel | Bawaan | Deskripsi |
|---|---|---|
| `SUAR_PROBE_ALLOWED_CIDRS` | *(kosong)* | Daftar CIDR privat/CGNAT opsional dipisahkan koma yang diizinkan untuk Endpoint Probes & inspeksi TLS (mis. `192.168.1.0/24,100.64.0.0/10` untuk LAN/Tailscale/NetBird). Loopback dan metadata cloud (`169.254.169.254`) tetap diblokir permanen. |
| `SUAR_PROBE_CONCURRENCY` | `8` | Jumlah maksimum eksekusi probe aktif secara bersamaan (`1..64`). |
| `SUAR_PROBE_RETENTION_DAYS` | `30` | Masa simpan hasil `endpoint_probe_results` dalam hari (`1..365`). |
| `SUAR_STORAGE_POLL_INTERVAL` | `30m` | Interval polling otomatis Storage Health per server (`5m..24h`). |
| `SUAR_STORAGE_CONCURRENCY` | `4` | Jumlah maksimum polling SSH Storage Health bersamaan (`1..32`). |
| `SUAR_NETWORK_POLL_INTERVAL` | `15m` | Interval polling otomatis Network Exposure & Firewall per server (`5m..24h`). |
| `SUAR_NETWORK_CONCURRENCY` | `4` | Jumlah maksimum polling SSH Network Exposure bersamaan (`1..32`). |
| `SUAR_UPDATE_CHECK` | `true` | Mengaktifkan pemeriksaan pembaruan GitHub Releases ter-cache khusus admin (cache 12 jam). Atur ke `false` (`0`/`no`/`off`) untuk deployment *air-gapped* atau luring. |

> **Sudoers *read-only* opsional untuk Storage Health:** Akun SSH non-root dapat membaca telemetri SMART, NVMe, dan ZFS tanpa hak penuh root dengan menambahkan berkas `/etc/sudoers.d/suar-storage` berhak minimal:
> ```sudoers
> suar ALL=(root) NOPASSWD: /usr/sbin/smartctl, /usr/sbin/nvme, /sbin/zpool, /usr/sbin/zpool
> ```

---

## Pengembangan & Struktur Repositori

```text
backend/      Go API, mesin SSH/SFTP, pemantauan, RBAC, dan migrasi
frontend/     SvelteKit + TypeScript SPA (Tailwind CSS, shadcn-svelte)
scripts/      Skrip pemeriksaan, build kontainer, dan bundel luring (Docker & Podman)
docs/         Arsitektur, keamanan, API, deployment, dan ADR
Dockerfile    Build multi-stage -> image distroless non-root
compose.yaml  Konfigurasi deployment Docker/Podman Compose yang diperkeras
VERSION       Versi kanonis proyek
```

Jalankan seluruh pemeriksaan (otomatis menggunakan Podman atau Docker; ganti dengan `CONTAINER_RUNTIME=docker`):

```bash
./scripts/check.sh
```

Lihat [CONTRIBUTING.md](CONTRIBUTING.md) dan [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) untuk rincian penyiapan lokal.

---

## Pertanyaan Umum (FAQ)

<details>
<summary>Bukankah pemantauan melalui SSH lebih berisiko daripada memasang agen?</summary>

Tidak — di sebagian besar lingkungan justru memperkecil permukaan serangan. Agen tradisional menjalankan daemon pihak ketiga 24/7 (sering kali sebagai `root`) dan membuka port tambahan atau tunnel keluar persisten yang harus terus ditambal terpisah. Suar memanfaatkan kembali daemon OpenSSH yang sudah diperkeras (di balik firewall, VPN, atau rantai SSH jump host hingga 5 hop), mengenkripsi kredensial dengan AES-256-GCM di brankasnya, mewajibkan kepercayaan *host key* eksplisit (tanpa auto-TOFU), serta menegakkan Scoped RBAC, 2FA TOTP opsional, dan Log Audit *fail-closed*. Lihat [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) untuk rinciannya.

</details>

<details>
<summary>Apakah Suar membutuhkan akses <code>root</code> di server target?</summary>

Tidak. Seluruh kolektor pemantauan, pemeriksaan pembaruan OS/reboot, dan probe daya menjalankan perintah *read-only* dan bekerja dengan pengguna non-`sudo` terkunci seperti `suar-mon` (bahkan dengan `restrict,no-pty` pada `authorized_keys`). Hanya sensor daya terbatas kernel seperti IPMI (`/dev/ipmi0`) atau Intel/AMD RAPL (`energy_uj`) yang memerlukan izin baca grup/udev granular opsional jika Anda menginginkan pembacaan watt perangkat keras tanpa `root`. Lihat [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md).

</details>

<details>
<summary>Mengapa metrik daya (Watt) dan energi (kWh) kosong di VPS saya?</summary>

Suar memeriksa sumber daya secara berurutan (`IPMI → UPS → hwmon → RAPL`). Sebagian besar hypervisor VPS cloud tidak mengekspos sensor daya fisik maupun penghitung RAPL ke VM tamu, sehingga Suar menampilkan `—` secara rapi tanpa menandai server bermasalah. Anda dapat mengatur **Idle Watts** dan **Max / Rated TDP Watts** secara opsional di pengaturan **Power Monitoring** server untuk mengaktifkan estimasi Watt dan kWh berbasis utilisasi CPU (ditandai jelas dengan lencana `Est.`).

</details>

<details>
<summary>Seberapa berat beban polling SSH terhadap sumber daya server target?</summary>

Sangat ringan. Setiap siklus polling membuka satu sesi SSH dan menjalankan perintah Linux *read-only* standar yang cepat (`/proc/stat`, `/proc/meminfo`, `/proc/loadavg`, `df`, dll.) dengan batas waktu dan batas ukuran keluaran ketat — tanpa daemon latar belakang, jejak memori permanen, atau konsumsi CPU saat jeda antar-polling.

</details>

<details>
<summary>Mengapa Suar menggunakan lisensi AGPLv3?</summary>

AGPLv3 menjamin Suar tetap bebas untuk di-host sendiri, diperiksa, dan dimodifikasi bagi kebutuhan personal maupun tim, sekaligus memastikan siapa pun yang memodifikasi Suar lalu menawarkannya sebagai layanan terkelola membagikan perbaikannya kembali ke komunitas. Organisasi yang membutuhkan pengecualian distribusi proprieter atau SaaS dapat menghubungi `admin@terminalterbuka.com` untuk lisensi komersial.

</details>

---

## Dukungan

Jika Suar membantu menghemat waktu Anda dalam mengelola server, pertimbangkan untuk mendukung pengembangannya:

[![☕ Support on Saweria](https://img.shields.io/badge/☕_Support_on_Saweria-10b981?style=flat-square&labelColor=0f172a)](https://saweria.co/terminalterbuka)

---

## Inspirasi

Pendekatan *agentless* berbasis SSH pada Suar untuk pemantauan dan operasi server Linux terinspirasi secara konseptual oleh [Lightkeeper](https://github.com/kalaksi/lightkeeper). Suar dibangun secara independen dari nol sebagai platform web *self-hosted* multi-pengguna dengan RBAC, Fleet Radar, multi-hop jump host, serta ruang kerja WebSSH/SFTP terintegrasi.

---

## Lisensi

Suar adalah perangkat lunak bebas berlisensi **GNU Affero General Public License v3.0 (AGPLv3)** — lihat [LICENSE](LICENSE).

**Lisensi Komersial & Masukan:** Lisensi komersial tersedia bagi organisasi yang memerlukan pengecualian dari ketentuan AGPLv3 (seperti integrasi proprieter, distribusi OEM, atau layanan SaaS komersial tanpa pembukaan kode sumber). Untuk pertanyaan lisensi komersial/Pro atau masukan umum, hubungi `admin@terminalterbuka.com` (atau buka GitHub Issue untuk laporan bug dan permintaan fitur).
