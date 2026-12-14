#!/usr/bin/env bash
# Single source of truth for building and packing Suar's offline preview bundle.
# Usage: ./scripts/pack-offline-release.sh [VERSION] [PLATFORM]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:-$(tr -d '[:space:]' <"$ROOT/VERSION")}"
PLATFORM="${2:-linux/amd64}"
ARCH_SUFFIX="${PLATFORM##*/}"

if [[ -n "${CONTAINER_RUNTIME:-}" ]]; then
  RT="$CONTAINER_RUNTIME"
elif command -v docker >/dev/null 2>&1; then
  RT="docker"
elif command -v podman >/dev/null 2>&1; then
  RT="podman"
else
  echo "error: neither docker nor podman found (set CONTAINER_RUNTIME)" >&2
  exit 1
fi

BUNDLE_DIR="$ROOT/dist/suar-v${VERSION}-preview"
IMAGE_TAG="suar:v${VERSION}"
FULL_TAG="docker.io/library/suar:v${VERSION}"
TAR_NAME="suar-v${VERSION}-${ARCH_SUFFIX}.tar.gz"
BUNDLE_TAR="$ROOT/dist/suar-v${VERSION}-preview.tar.gz"

mkdir -p "$BUNDLE_DIR"

COMMIT="$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"
BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

echo "==> Building $IMAGE_TAG ($PLATFORM) with $RT"
BUILD_FLAGS=(--platform "$PLATFORM")
[[ "$RT" == "podman" ]] && BUILD_FLAGS+=(--format docker)

"$RT" build "${BUILD_FLAGS[@]}" \
  --build-arg COMMIT="$COMMIT" \
  --build-arg BUILD_DATE="$BUILD_DATE" \
  -t "$FULL_TAG" \
  -f "$ROOT/Dockerfile" "$ROOT"

if [[ "$RT" == "docker" ]]; then
  docker tag "$FULL_TAG" "$IMAGE_TAG" || true
fi

echo "==> Exporting image to $BUNDLE_DIR/$TAR_NAME"
if [[ "$RT" == "podman" ]]; then
  "$RT" save --format docker-archive "$FULL_TAG" | gzip -c > "$BUNDLE_DIR/$TAR_NAME"
else
  "$RT" save "$IMAGE_TAG" | gzip -c > "$BUNDLE_DIR/$TAR_NAME"
fi

echo "==> Generating compose.yml, .env.example, README.md"
cat > "$BUNDLE_DIR/compose.yml" <<EOF
# Suar Offline Preview Bundle (v${VERSION})
# Compatible with both Docker Compose v2 and Podman Compose.
name: suar

services:
  postgres:
    image: docker.io/library/postgres:16-alpine
    environment:
      POSTGRES_DB: \${SUAR_POSTGRES_DB:-suar}
      POSTGRES_USER: \${SUAR_POSTGRES_USER:-suar}
      POSTGRES_PASSWORD: \${SUAR_POSTGRES_PASSWORD:?SUAR_POSTGRES_PASSWORD must be set in .env}
    volumes:
      - suar-pgdata:/var/lib/postgresql/data
    networks:
      - suar-internal
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -h 127.0.0.1 -U \${SUAR_POSTGRES_USER:-suar} -d \${SUAR_POSTGRES_DB:-suar}"]
      interval: 5s
      timeout: 5s
      retries: 10
      start_period: 10s
    restart: unless-stopped

  suar:
    image: suar:v${VERSION}
    pull_policy: never
    depends_on:
      postgres:
        condition: service_healthy
    ports:
      - "\${SUAR_BIND:-127.0.0.1}:\${SUAR_PORT:-8080}:8080"
    networks:
      - default
      - suar-internal
    env_file:
      - .env
    environment:
      - SUAR_ENV=\${SUAR_ENV:-production}
      - SUAR_LOG_LEVEL=\${SUAR_LOG_LEVEL:-info}
      - SUAR_DATABASE_URL=\${SUAR_DATABASE_URL:-postgres://\${SUAR_POSTGRES_USER:-suar}:\${SUAR_POSTGRES_PASSWORD:?SUAR_POSTGRES_PASSWORD must be set in .env}@postgres:5432/\${SUAR_POSTGRES_DB:-suar}?sslmode=disable}
      - SUAR_COOKIE_SECURE=\${SUAR_COOKIE_SECURE:-auto}
      - SUAR_TRUSTED_ORIGIN=\${SUAR_TRUSTED_ORIGIN:-}
    read_only: true
    tmpfs:
      - /tmp
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    healthcheck:
      test: ["CMD", "/usr/local/bin/suar", "healthcheck"]
      interval: 30s
      timeout: 5s
      start_period: 10s
      retries: 3
    restart: unless-stopped

networks:
  suar-internal:
    driver: bridge
    internal: true

volumes:
  suar-pgdata:
EOF

cat > "$BUNDLE_DIR/.env.example" <<EOF
# ============================================================================
# Suar v${VERSION} Offline Preview — Environment Configuration
# Salin file ini ke \`.env\` (\`cp .env.example .env\`) lalu isi bagian WAJIB.
# ============================================================================

# ----------------------------------------------------------------------------
# 1. WAJIB DIISI (Required before first start)
# ----------------------------------------------------------------------------

# Password database PostgreSQL internal.
# Generate dengan: openssl rand -hex 32
SUAR_POSTGRES_PASSWORD=

# Master key untuk enkripsi SSH Credential Vault (wajib base64 32-byte).
# Generate dengan: openssl rand -base64 32
SUAR_CREDENTIAL_KEY=

# Akun administrator pertama (dipakai hanya saat database masih kosong).
# Generate password dengan: openssl rand -hex 16
SUAR_BOOTSTRAP_ADMIN_USERNAME=admin
SUAR_BOOTSTRAP_ADMIN_PASSWORD=

# Origin browser persis untuk WebSocket Terminal & Live Logs (tanpa trailing slash).
# Contoh HTTPS (di balik Nginx/Caddy): https://suar.example.com
# Contoh uji cepat HTTP langsung via IP VPS: http://<IP-VPS>:8080
SUAR_TRUSTED_ORIGIN=https://suar.example.com

# ----------------------------------------------------------------------------
# 2. OPSIONAL (Optional — nilai default ditampilkan)
# ----------------------------------------------------------------------------

# Bind address & port host (default 127.0.0.1 untuk reverse proxy; gunakan 0.0.0.0 untuk uji langsung via IP VPS).
# SUAR_BIND=127.0.0.1
# SUAR_PORT=8080

# Mode runtime & log.
# SUAR_ENV=production
# SUAR_LOG_LEVEL=info

# Cookie Secure flag: auto (= true di production), true, atau false.
# Set false HANYA untuk uji coba HTTP sementara tanpa TLS (bersama SUAR_TRUSTED_ORIGIN=http://...).
# SUAR_COOKIE_SECURE=auto

# Masa berlaku sesi login (maksimal 720h / 30 hari).
# SUAR_SESSION_TTL=24h

# Kredensial internal PostgreSQL (compose.yml).
# SUAR_POSTGRES_DB=suar
# SUAR_POSTGRES_USER=suar

# Override DSN PostgreSQL eksternal (set salah satu saja: SUAR_DATABASE_URL atau SUAR_DATABASE_URL_FILE).
# SUAR_DATABASE_URL=

# Tuning pool database.
# SUAR_DATABASE_MAX_OPEN_CONNS=25
# SUAR_DATABASE_MAX_IDLE_CONNS=5
# SUAR_DATABASE_CONN_MAX_LIFETIME=30m
# SUAR_DATABASE_CONN_MAX_IDLE_TIME=5m

# Monitoring & SSL Certificate polling.
# SUAR_MONITORING_ENABLED=true
# SUAR_MONITORING_INTERVAL=60s
# SUAR_CERT_CHECK_INTERVAL=6h
# SUAR_TELEMETRY_RETENTION=720h
EOF

cat > "$BUNDLE_DIR/README.md" <<EOF
# Suar v${VERSION} — Offline Preview Bundle

Suar adalah web console agentless berbasis SSH untuk memantau dan mengelola banyak server Linux dari satu tempat. Paket ini berisi image kontainer **Suar v${VERSION}** (\`${PLATFORM}\`) beserta konfigurasi \`compose.yml\` dan \`.env.example\` agar tester dapat memasang Suar langsung di VPS tanpa perlu menarik image Suar dari registry publik.

## Prasyarat
- **Docker** + **Docker Compose v2** (\`docker compose\`), **atau Podman** + **Podman Compose** (\`podman compose\`).
- Arsitektur host \`${PLATFORM}\`.
- \`openssl\` dan \`sha256sum\` untuk verifikasi arsip & pembuatan secret.
- **Koneksi internet satu kali saat awal:** Image Suar dimuat secara offline dari arsip \`${TAR_NAME}\`, tetapi host tetap memerlukan akses internet satu kali saat menjalankan \`compose up\` pertama kali untuk menarik image \`postgres:16-alpine\` (kecuali sudah tersedia di cache lokal).

---

## Panduan Pasang Cepat (5 Menit)

### 1. Verifikasi Checksum
\`\`\`bash
sha256sum -c SHA256SUMS
\`\`\`
Pastikan output menampilkan \`${TAR_NAME}: OK\`.

### 2. Load Image ke Runtime Lokal
**Docker:**
\`\`\`bash
docker load -i ${TAR_NAME}
\`\`\`
**Podman (padanan):**
\`\`\`bash
podman load -i ${TAR_NAME}
\`\`\`

### 3. Siapkan \`.env\`
\`\`\`bash
cp .env.example .env
\`\`\`
Isi seluruh variabel pada bagian **WAJIB DIISI** di \`.env\`:
- \`SUAR_POSTGRES_PASSWORD\`: hasil \`openssl rand -hex 32\`
- \`SUAR_CREDENTIAL_KEY\`: hasil \`openssl rand -base64 32\`
- \`SUAR_BOOTSTRAP_ADMIN_USERNAME\` & \`SUAR_BOOTSTRAP_ADMIN_PASSWORD\`: akun admin pertama (\`openssl rand -hex 16\`)
- \`SUAR_TRUSTED_ORIGIN\`: URL publik persis tanpa garis miring akhir, misal \`https://suar.example.com\`.

> **Uji Coba Cepat Tanpa Domain / Reverse Proxy (\`http://<IP-VPS>:8080\`):**
> Jika ingin menguji langsung lewat IP VPS tanpa TLS/domain, atur di \`.env\`:
> \`\`\`env
> SUAR_BIND=0.0.0.0
> SUAR_TRUSTED_ORIGIN=http://<IP-VPS>:8080
> SUAR_COOKIE_SECURE=false
> \`\`\`
> **Peringatan:** Mode HTTP polos ini hanya untuk uji coba sementara, **bukan untuk produksi** (karena cookie sesi dan lalu lintas web tidak terenkripsi TLS).

### 4. Jalankan Stack
**Docker:**
\`\`\`bash
docker compose up -d
\`\`\`
**Podman:**
\`\`\`bash
podman compose up -d
\`\`\`
Cek status hingga \`postgres\` dan \`suar\` berstatus \`healthy\`:
\`\`\`bash
docker compose ps
\`\`\`
Database PostgreSQL berjalan di jaringan internal (\`suar-internal\`) dan port-nya **tidak** diekspos ke publik. Migrasi skema database berjalan otomatis saat startup pertama.

### 5. Login & Setup Admin Pertama
1. Buka URL Suar di browser (\`https://suar.example.com\` atau \`http://<IP-VPS>:8080\` saat uji sementara).
2. Login menggunakan \`SUAR_BOOTSTRAP_ADMIN_USERNAME\` dan \`SUAR_BOOTSTRAP_ADMIN_PASSWORD\`.
3. Disarankan langsung mengaktifkan **Two-Factor Authentication (2FA)** di halaman **Settings**.
4. Tambahkan SSH Key di **SSH Keys**, lalu daftarkan server pertama Anda di **Servers**.

---

## Contoh Konfigurasi Reverse Proxy

Secara default Suar hanya listen di \`127.0.0.1:8080\`. Untuk penggunaan nyata, pasang reverse proxy TLS di depan Suar agar cookie sesi aman dan WebSocket (SSH Terminal & Live Logs) berjalan normal.

### Caddy
\`\`\`caddyfile
suar.example.com {
    reverse_proxy 127.0.0.1:8080
}
\`\`\`
*(Caddy otomatis menangani TLS Let's Encrypt dan WebSocket upgrade.)*

### Nginx
\`\`\`nginx
server {
    listen 80;
    server_name suar.example.com;
    return 301 https://\$host\$request_uri;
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

        proxy_set_header Host              \$host;
        proxy_set_header X-Real-IP         \$remote_addr;
        proxy_set_header X-Forwarded-For   \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;

        # Dukungan WebSocket untuk SSH Terminal & Live Logs
        proxy_set_header Upgrade           \$http_upgrade;
        proxy_set_header Connection        \$connection_upgrade;
        proxy_read_timeout 3600s;
    }
}
\`\`\`
Tambahkan blok \`map\` berikut di dalam \`http { ... }\` pada \`/etc/nginx/nginx.conf\`:
\`\`\`nginx
map \$http_upgrade \$connection_upgrade {
    default upgrade;
    ''      close;
}
\`\`\`

---

## Catatan Fitur & Batasan Versi Preview
- **Tersedia:** Agentless SSH server management, **1-hop SSH Jump Host (Bastion)** untuk server di jaringan privat, Fleet metrics + 24-sample heartbeat bar, Interactive WebSSH Terminal, SFTP File Manager + Inline Text/Config Editor (batas 1 MiB, UTF-8/anti-biner), Live & Historical Logs, Service/Container Runtime Inspector, Runbooks, SSL/TLS Certificate Monitoring + Telegram/Webhook Alerting, Scoped RBAC, 2FA TOTP, Audit Log, serta proteksi Primary Admin.
- **Batasan Preview:**
  - Deteksi **OS Package Updates & Reboot Required** bersifat **strictly read-only** (membaca cache paket lokal OS yang sudah ada; tidak menjalankan \`apt-get update\` / \`dnf makecache\`).
  - Bundle ini ditujukan untuk evaluasi/preview offline pada host \`${PLATFORM}\`.

---

## Feedback & Laporan Bug
Jika menemukan bug, kendala instalasi, atau masukan UX selama pengujian preview ini, silakan laporkan ke:
- **Saluran Laporan:** \`<isi-link-issue-atau-grup-tester>\`
- **Kontak PIC:** \`<isi-email-atau-handle-PIC>\`
- Sertakan output \`docker compose ps\` / \`docker compose logs --tail=50 suar\` (hapus nilai rahasia sebelum mengirim) serta versi OS/runtime host yang digunakan.
EOF

echo "==> Generating SHA256SUMS"
(cd "$BUNDLE_DIR" && sha256sum "$TAR_NAME" > SHA256SUMS)

echo "==> Packing complete bundle archive: $BUNDLE_TAR"
tar -C "$ROOT/dist" -czf "$BUNDLE_TAR" "suar-v${VERSION}-preview"

echo "==> Done:"
ls -lh "$BUNDLE_DIR" "$BUNDLE_TAR"
