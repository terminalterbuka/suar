# Suar

[English](README.md) | Bahasa Indonesia

[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=terminalterbuka_suar&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=terminalterbuka_suar)
[![Security Rating](https://sonarcloud.io/api/project_badges/measure?project=terminalterbuka_suar&metric=security_rating)](https://sonarcloud.io/summary/new_code?id=terminalterbuka_suar)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=terminalterbuka_suar&metric=coverage)](https://sonarcloud.io/summary/new_code?id=terminalterbuka_suar)

**Observe. Access. Operate.**

**Suar** adalah konsol operasi server Linux *agentless* berbasis SSH. Kelola pemantauan, respons insiden, terminal WebSSH, berkas SFTP, log, runbook, postur keamanan, dan alur persetujuan dari satu binary Go ringan serta antarmuka SvelteKit yang didukung PostgreSQL, tanpa memasang agen apa pun di server target.

- **Dokumentasi:** [suar.terminalterbuka.com/id/](https://suar.terminalterbuka.com/id/)
- **Panduan & FAQ:** [suar.terminalterbuka.com/id/](https://suar.terminalterbuka.com/id/) · [Panduan Deployment](docs/DEPLOYMENT.md) · [Model Keamanan](docs/SECURITY_MODEL.md) · [Panduan MCP](docs/MCP.md)
- **Rilis:** [GitHub Releases](https://github.com/terminalterbuka/suar/releases) · [Changelog](CHANGELOG.md)
- **Keamanan:** [SECURITY.md](SECURITY.md)

---

## Fitur Utama

- **Pemantauan SSH Agentless & Fleet Radar:** Kumpulkan telemetri CPU, memori, disk/inode, jaringan, suhu, penyimpanan (`SMART`, `NVMe`, `ZFS`, `mdadm`), daya/energi, pembaruan OS, dan daftar pantau layanan/kontainer melalui SSH keluar saja, termasuk rantai *jump host* berlapis dan tampilan Fleet Radar polar *real-time*.
- **Terminal WebSSH, SFTP & Kontrol Runtime:** Ruang kerja WebSSH multi-tab dengan tata letak *split pane*, manajer berkas SFTP dan editor inline, kontrol runtime `systemd`/Docker/Podman, serta penelusuran log langsung maupun historis.
- **Fleet Runbooks & Penjadwalan:** Eksekusi skrip berparameter ke banyak server dengan keluaran terbatas, jadwal cron berulang dalam zona waktu IANA, serta pewarisan atau *override* cakupan target.
- **Alerting, Probe, Pemeliharaan & Forensics:** Probe endpoint aktif HTTP/HTTPS/TLS/TCP dengan penjaga anti-SSRF serta penilaian keamanan TLS/header, notifikasi multi-kanal (Telegram, Webhook, `ntfy`, SMTP) dengan routing prioritas dan snooze, jendela pemeliharaan terjadwal dengan pengecualian Uptime SLA, serta snapshot auto-forensics dan postmortem Markdown.
- **Postur Keamanan, Drift, Auth Watch & Persetujuan:** Audit hardening Linux *agentless*, deteksi *drift* postur dan port, peta `authorized_keys` lintas armada, pemantauan persistensi, pantauan anomali autentikasi/login, akses *break-glass* Just-in-Time (JIT) dengan pemutusan WebSSH seketika, serta persetujuan Human-in-the-Loop (HITL) Four-Eyes.
- **MCP Server, Scoped RBAC, OIDC & Cadangan Terenkripsi:** Server Model Context Protocol (MCP) opsional bagi asisten AI dengan guardrail HITL per token, RBAC berbasis cakupan grup/tag, 2FA TOTP, OIDC/SSO, log audit *fail-closed*, dan cadangan portabel terenkripsi `.suarbak`.
- **Notifikasi Langsung & Runtime Diperkeras:** Aliran notifikasi SSE dan audio peringatan *real-time*, berjalan dalam kontainer *distroless* non-root minimal bersama PostgreSQL pada jaringan internal terisolasi.

Untuk panduan fitur lengkap, arsitektur, dan referensi konfigurasi, kunjungi **[suar.terminalterbuka.com/id/](https://suar.terminalterbuka.com/id/)**.

---

## Mulai Cepat

Suar dijalankan dengan **Docker Compose** atau **Podman Compose** menggunakan [`compose.yaml`](compose.yaml) dan PostgreSQL.

1. Salin `.env.example` menjadi `.env` dan isi rahasia wajib (`SUAR_POSTGRES_PASSWORD`, `SUAR_CREDENTIAL_KEY`, `SUAR_BOOTSTRAP_ADMIN_USERNAME`, `SUAR_BOOTSTRAP_ADMIN_PASSWORD`, serta `SUAR_TRUSTED_ORIGIN`):

```bash
cp .env.example .env
echo "SUAR_POSTGRES_PASSWORD=$(openssl rand -hex 32)"
echo "SUAR_CREDENTIAL_KEY=$(openssl rand -base64 32)"
echo "SUAR_BOOTSTRAP_ADMIN_PASSWORD=$(openssl rand -hex 16)"
```

2. Jalankan Suar (bangun lokal atau gunakan image GHCR yang dipublikasikan):

```bash
# Bangun lokal dari kode sumber
docker compose up -d --build
# atau: podman compose up -d --build

# Atau gunakan image GHCR (sematkan tag rilis dari GitHub Releases untuk produksi)
SUAR_IMAGE=ghcr.io/terminalterbuka/suar SUAR_IMAGE_TAG=latest docker compose up -d
# atau: SUAR_IMAGE=ghcr.io/terminalterbuka/suar SUAR_IMAGE_TAG=latest podman compose up -d
```

Secara bawaan, Suar terikat ke `127.0.0.1:8080` dan menjalankan migrasi basis data otomatis saat pertama kali menyala. Lihat [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) dan [suar.terminalterbuka.com/id/](https://suar.terminalterbuka.com/id/) untuk konfigurasi *reverse proxy* TLS, paket *air-gapped* (`./scripts/pack-offline-release.sh`), dan referensi lengkap variabel lingkungan.

---

## Pengembangan

```text
backend/      Go API, mesin SSH/SFTP, pemantauan, keamanan, RBAC, dan migrasi
frontend/     SvelteKit + TypeScript SPA (Tailwind CSS, shadcn-svelte)
scripts/      Skrip verifikasi, build kontainer, dan bundel luring
docs/         Panduan arsitektur, keamanan, API, MCP, dan deployment
compose.yaml  Konfigurasi deployment Docker/Podman Compose yang diperkeras
```

Jalankan seluruh rangkaian verifikasi dalam kontainer (Podman atau Docker):

```bash
./scripts/check.sh
```

Lihat [CONTRIBUTING.md](CONTRIBUTING.md) dan [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) untuk rincian pengembangan lokal.

---

## Dukungan & Inspirasi

Jika Suar membantu operasional infrastruktur Anda, pertimbangkan untuk mendukung pengembangannya:

[![☕ Support on Saweria](https://img.shields.io/badge/☕_Support_on_Saweria-10b981?style=flat-square&labelColor=0f172a)](https://saweria.co/terminalterbuka)

Pendekatan *agentless* berbasis SSH pada Suar terinspirasi secara konseptual oleh [Lightkeeper](https://github.com/kalaksi/lightkeeper) dan dibangun secara independen dari nol sebagai platform operasi multi-pengguna *self-hosted*.

---

## Lisensi

Suar adalah perangkat lunak bebas berlisensi **GNU Affero General Public License (AGPLv3)**. Lihat [LICENSE](LICENSE).

Untuk pertanyaan lisensi komersial atau masukan, hubungi `admin@terminalterbuka.com`, atau buka GitHub Issue untuk laporan bug dan permintaan fitur.
