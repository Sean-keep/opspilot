#!/usr/bin/env bash
# OpsPilot one-click bare-metal deployment for Ubuntu 24.04 (22.04 / Debian 12
# also work). No containers: apt + venv + systemd, with a no-systemd fallback
# that starts the same processes directly (container-like hosts).
#
#   sudo ./scripts/deploy-ubuntu.sh
#
# Re-running is the upgrade path: code is re-synced, dependencies refreshed,
# migrations applied, services restarted. Data is never wiped; an existing
# database with tables is backed up (mysqldump) before anything changes, and
# an existing env file is never overwritten — only missing keys are appended,
# and only empty secret values are filled with freshly generated ones.
#
# Database modes:
#   * Local (default): installs MySQL 8 via apt if absent, creates the
#     database/user additively, generates the DB password into the env file.
#   * External: set OPSPILOT_DB_HOST to a non-loopback host (or EXTERNAL_DB=1)
#     and supply OPSPILOT_DB_USER / OPSPILOT_DB_PASSWORD / OPSPILOT_DB_NAME.
#     Nothing MySQL-server-shaped is installed or started, and an already
#     configured connection in the env file is never rewritten.
#
# Exposure: the API binds 127.0.0.1 only; nginx serves the frontend on
# 127.0.0.1:${HTTP_PORT} by default. Put your own TLS reverse proxy in front,
# or set BIND_ADDR=0.0.0.0 if you really mean to expose it directly.
#
# Overrides (environment): INSTALL_DIR HTTP_PORT API_PORT BIND_ADDR REPO_URL
# BRANCH SRC_DIR ENV_FILE MASTER_KEY_FILE WEB_ROOT APP_USER EXTERNAL_DB
# FORCE_NO_SYSTEMD SKIP_FRONTEND SKIP_NGINX OPSPILOT_BOOTSTRAP_PASSWORD
# OPSPILOT_DB_HOST OPSPILOT_DB_PORT OPSPILOT_DB_NAME OPSPILOT_DB_USER
# OPSPILOT_DB_PASSWORD PIP_INDEX_URL NPM_CONFIG_REGISTRY
set -euo pipefail

INSTALL_DIR="${INSTALL_DIR:-/opt/opspilot}"
HTTP_PORT="${HTTP_PORT:-8088}"
API_PORT="${API_PORT:-8080}"
BIND_ADDR="${BIND_ADDR:-127.0.0.1}"
REPO_URL="${REPO_URL:-https://github.com/Sean-keep/opspilot.git}"
BRANCH="${BRANCH:-master}"
ENV_FILE="${ENV_FILE:-/etc/opspilot/opspilot.env}"
MASTER_KEY_FILE="${MASTER_KEY_FILE:-/etc/opspilot/master.key}"
WEB_ROOT="${WEB_ROOT:-/var/www/opspilot}"
APP_USER="${APP_USER:-opspilot}"
LOG_DIR="${LOG_DIR:-/var/log/opspilot}"

log()  { printf '[deploy] %s\n' "$*"; }
warn() { printf '[deploy] WARNING: %s\n' "$*" >&2; }
fail() { printf '[deploy] ERROR: %s\n' "$*" >&2; exit 1; }

[[ "$(id -u)" -eq 0 ]] || fail "run as root (sudo ./scripts/deploy-ubuntu.sh)"

# ---------------------------------------------------------------------------
# Environment detection
# ---------------------------------------------------------------------------
HAS_SYSTEMD=0
if [[ -z "${FORCE_NO_SYSTEMD:-}" && -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
  HAS_SYSTEMD=1
fi
log "systemd: $([[ $HAS_SYSTEMD -eq 1 ]] && echo yes || echo 'no (direct-process fallback)')"

if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  case "${ID:-}" in
    ubuntu|debian) log "OS: ${PRETTY_NAME:-$ID}" ;;
    *) warn "untested OS '${ID:-unknown}' — script targets Ubuntu 24.04" ;;
  esac
fi

# Read one key from the existing env file without evaluating it.
env_get() {
  local key="$1" file="$2" line
  [[ -f "$file" ]] || return 0
  line="$(grep -E "^${key}=" "$file" | tail -n 1 || true)"
  [[ -n "$line" ]] || return 0
  printf '%s' "${line#*=}"
}

# Effective DB settings: explicit environment wins, then the existing env
# file (never rewritten), then defaults. External = non-loopback host.
DB_HOST="${OPSPILOT_DB_HOST:-$(env_get OPSPILOT_DB_HOST "$ENV_FILE")}"
DB_HOST="${DB_HOST:-127.0.0.1}"
DB_PORT="${OPSPILOT_DB_PORT:-$(env_get OPSPILOT_DB_PORT "$ENV_FILE")}"
DB_PORT="${DB_PORT:-3306}"
DB_NAME="${OPSPILOT_DB_NAME:-$(env_get OPSPILOT_DB_NAME "$ENV_FILE")}"
DB_NAME="${DB_NAME:-opspilot}"
DB_USER="${OPSPILOT_DB_USER:-$(env_get OPSPILOT_DB_USER "$ENV_FILE")}"
DB_USER="${DB_USER:-opspilot}"
DB_PASSWORD="${OPSPILOT_DB_PASSWORD:-$(env_get OPSPILOT_DB_PASSWORD "$ENV_FILE")}"

EXTERNAL=0
case "$DB_HOST" in
  127.0.0.1|localhost|::1) ;;
  *) EXTERNAL=1 ;;
esac
[[ -n "${EXTERNAL_DB:-}" ]] && EXTERNAL=1
if [[ $EXTERNAL -eq 1 ]]; then
  log "database: external MySQL at ${DB_HOST}:${DB_PORT}/${DB_NAME} (user ${DB_USER})"
  [[ -n "$DB_PASSWORD" ]] || fail "external database: set OPSPILOT_DB_PASSWORD (or pre-fill ${ENV_FILE}); refusing to invent credentials for a database we do not own"
else
  log "database: local MySQL (127.0.0.1:${DB_PORT}/${DB_NAME})"
fi

# ---------------------------------------------------------------------------
# Packages (only what is missing)
# ---------------------------------------------------------------------------
APT_UPDATED=0
apt_install() {
  local pkgs=()
  local p
  for p in "$@"; do
    dpkg -s "$p" >/dev/null 2>&1 || pkgs+=("$p")
  done
  [[ ${#pkgs[@]} -eq 0 ]] && return 0
  log "apt install: ${pkgs[*]}"
  export DEBIAN_FRONTEND=noninteractive
  if [[ $APT_UPDATED -eq 0 ]]; then
    APT_UPDATED=1
    # A dead mirror must not hang the deploy for minutes: short timeouts,
    # one retry, and if package lists already exist a failed update is a
    # warning — the install below is the real test.
    if ! apt-get update -qq \
        -o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15 \
        -o Acquire::Retries=1; then
      if ls /var/lib/apt/lists/*_Packages >/dev/null 2>&1; then
        warn "apt-get update failed (mirror unreachable?); continuing with existing package lists"
      else
        fail "apt-get update failed and no package lists exist; fix apt sources and re-run"
      fi
    fi
  fi
  apt-get install -y -qq \
    -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 \
    -o Acquire::Retries=2 "${pkgs[@]}"
}

command -v curl >/dev/null 2>&1 || apt_install curl ca-certificates
command -v rsync >/dev/null 2>&1 || apt_install rsync || warn "rsync unavailable, falling back to tar sync"

# Python >= 3.12 (Ubuntu 24.04 ships 3.12).
PYTHON_BIN=""
for cand in python3.12 python3; do
  if command -v "$cand" >/dev/null 2>&1; then
    if "$cand" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)'; then
      PYTHON_BIN="$cand"; break
    fi
  fi
done
if [[ -z "$PYTHON_BIN" ]]; then
  apt_install python3.12 python3.12-venv || fail "Python 3.12+ not available; install it and re-run"
  PYTHON_BIN=python3.12
fi
"$PYTHON_BIN" -c 'import venv' 2>/dev/null || apt_install python3-venv python3.12-venv || true
log "python: $($PYTHON_BIN --version)"

# Node >= 20 for the frontend build only.
if [[ -z "${SKIP_FRONTEND:-}" ]]; then
  NODE_OK=0
  if command -v node >/dev/null 2>&1; then
    NODE_MAJOR="$(node -v | sed -E 's/^v([0-9]+).*/\1/')"
    [[ "$NODE_MAJOR" -ge 20 ]] && NODE_OK=1
  fi
  if [[ $NODE_OK -eq 0 ]]; then
    log "installing Node 20 via NodeSource (frontend build)"
    curl -fsSL https://deb.nodesource.com/setup_20.x | bash - >/dev/null
    apt_install nodejs
  fi
  log "node: $(node --version)"
fi

# ---------------------------------------------------------------------------
# Source sync (upgrade = re-run; never touches .venv / backups / data / env)
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="${SRC_DIR:-}"
if [[ -z "$SRC_DIR" && -f "${SCRIPT_DIR}/../pyproject.toml" ]]; then
  SRC_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
fi

mkdir -p "$INSTALL_DIR" "$INSTALL_DIR/backups" "$INSTALL_DIR/data" "$LOG_DIR" "$(dirname "$ENV_FILE")" "$(dirname "$MASTER_KEY_FILE")"

if [[ -n "$SRC_DIR" && "$SRC_DIR" != "$INSTALL_DIR" ]]; then
  log "syncing code ${SRC_DIR} -> ${INSTALL_DIR}"
  if command -v rsync >/dev/null 2>&1; then
    rsync -a --delete \
      --exclude '.git/' --exclude '.venv/' --exclude 'backups/' --exclude 'data/' \
      --exclude '.env' --exclude 'frontend/node_modules/' --exclude 'frontend/dist/' \
      --exclude '__pycache__/' --exclude '*.egg-info/' \
      "${SRC_DIR}/" "${INSTALL_DIR}/"
  else
    (cd "$SRC_DIR" && tar cf - \
      --exclude='./.git' --exclude='./.venv' --exclude='./backups' --exclude='./data' \
      --exclude='./.env' --exclude='./frontend/node_modules' --exclude='./frontend/dist' \
      --exclude='__pycache__' .) | (cd "$INSTALL_DIR" && tar xf -)
  fi
elif [[ -z "$SRC_DIR" ]]; then
  if [[ -d "${INSTALL_DIR}/.git" ]]; then
    log "updating checkout in ${INSTALL_DIR} (branch ${BRANCH})"
    git -C "$INSTALL_DIR" fetch origin "$BRANCH"
    git -C "$INSTALL_DIR" checkout "$BRANCH"
    git -C "$INSTALL_DIR" pull --ff-only origin "$BRANCH"
  elif [[ -f "${INSTALL_DIR}/pyproject.toml" ]]; then
    log "code already in ${INSTALL_DIR}, leaving it as-is"
  else
    command -v git >/dev/null 2>&1 || apt_install git
    log "cloning ${REPO_URL} (${BRANCH}) -> ${INSTALL_DIR}"
    git clone --branch "$BRANCH" "$REPO_URL" "${INSTALL_DIR}.clone-tmp"
    rsync -a "${INSTALL_DIR}.clone-tmp/" "${INSTALL_DIR}/"
    rm -rf "${INSTALL_DIR}.clone-tmp"
  fi
else
  log "running from ${INSTALL_DIR} itself, no sync needed"
fi
[[ -f "${INSTALL_DIR}/pyproject.toml" ]] || fail "no pyproject.toml in ${INSTALL_DIR} after sync"

# Service user (also used by the no-systemd fallback via runuser).
if ! id "$APP_USER" >/dev/null 2>&1; then
  useradd --system --home "$INSTALL_DIR" --shell /usr/sbin/nologin "$APP_USER" \
    || fail "could not create system user ${APP_USER}"
fi

# ---------------------------------------------------------------------------
# Stop running services before changing code/schema under them
# ---------------------------------------------------------------------------
stop_services() {
  if [[ $HAS_SYSTEMD -eq 1 ]]; then
    systemctl stop opspilot-api opspilot-worker 2>/dev/null || true
  fi
  local name pid
  for name in api worker; do
    if [[ -f "${INSTALL_DIR}/data/${name}.pid" ]]; then
      pid="$(cat "${INSTALL_DIR}/data/${name}.pid" 2>/dev/null || true)"
      if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        for _ in $(seq 1 10); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
        kill -9 "$pid" 2>/dev/null || true
      fi
      rm -f "${INSTALL_DIR}/data/${name}.pid"
    fi
  done
}
stop_services

# ---------------------------------------------------------------------------
# Python venv + dependencies
# ---------------------------------------------------------------------------
if [[ ! -x "${INSTALL_DIR}/.venv/bin/python" ]]; then
  log "creating venv"
  "$PYTHON_BIN" -m venv "${INSTALL_DIR}/.venv"
fi
log "installing Python dependencies"
"${INSTALL_DIR}/.venv/bin/pip" install -q --upgrade pip
"${INSTALL_DIR}/.venv/bin/pip" install -q -e "$INSTALL_DIR"

# ---------------------------------------------------------------------------
# Frontend build -> WEB_ROOT
# ---------------------------------------------------------------------------
if [[ -z "${SKIP_FRONTEND:-}" ]]; then
  log "building frontend"
  (cd "${INSTALL_DIR}/frontend" && npm ci --no-audit --no-fund >/dev/null && npm run build >/dev/null)
  [[ -f "${INSTALL_DIR}/frontend/dist/index.html" ]] || fail "frontend build produced no dist/index.html"
  mkdir -p "$WEB_ROOT"
  if command -v rsync >/dev/null 2>&1; then
    rsync -a --delete "${INSTALL_DIR}/frontend/dist/" "${WEB_ROOT}/"
  else
    cp -a "${INSTALL_DIR}/frontend/dist/." "${WEB_ROOT}/"
  fi
  # nginx workers run as www-data; a restrictive umask on the build host
  # otherwise leaves dist files unreadable and the site answers 403.
  chmod a+x "$(dirname "$WEB_ROOT")" 2>/dev/null || true
  chmod -R a+rX "$WEB_ROOT"
  log "frontend -> ${WEB_ROOT}"
else
  warn "SKIP_FRONTEND set: frontend not built"
fi

# ---------------------------------------------------------------------------
# Env file + secrets: create if absent, append missing keys, fill only
# empty secret values. Existing values are never overwritten.
# ---------------------------------------------------------------------------
gen_secret() { "${INSTALL_DIR}/.venv/bin/python" -c 'import secrets; print(secrets.token_urlsafe(48))'; }
gen_password() { "${INSTALL_DIR}/.venv/bin/python" -c 'import secrets; print(secrets.token_urlsafe(24))'; }

touch "$ENV_FILE"
chmod 600 "$ENV_FILE"

env_ensure() { # key value — append only if key absent
  local key="$1" value="$2"
  if ! grep -qE "^${key}=" "$ENV_FILE"; then
    printf '%s=%s\n' "$key" "$value" >> "$ENV_FILE"
  fi
}
env_fill_empty() { # key value — set only if absent or empty
  local key="$1" value="$2" current
  current="$(env_get "$key" "$ENV_FILE")"
  if [[ -z "$current" ]]; then
    if grep -qE "^${key}=" "$ENV_FILE"; then
      # Rewrite just this line; value is generated (urlsafe / path), no sed metachars beyond / in paths.
      local tmp
      tmp="$(mktemp)"
      grep -vE "^${key}=" "$ENV_FILE" > "$tmp" || true
      printf '%s=%s\n' "$key" "$value" >> "$tmp"
      cat "$tmp" > "$ENV_FILE"
      rm -f "$tmp"
    else
      printf '%s=%s\n' "$key" "$value" >> "$ENV_FILE"
    fi
    printf '%s' "$value"
  else
    printf '%s' "$current"
  fi
}

env_ensure OPSPILOT_ENV production
env_ensure OPSPILOT_API_HOST 127.0.0.1
env_ensure OPSPILOT_API_PORT "$API_PORT"
env_ensure OPSPILOT_DB_HOST "$DB_HOST"
env_ensure OPSPILOT_DB_PORT "$DB_PORT"
env_ensure OPSPILOT_DB_NAME "$DB_NAME"
env_ensure OPSPILOT_DB_USER "$DB_USER"
env_ensure OPSPILOT_LOG_LEVEL INFO

SECRET_KEY="$(env_get OPSPILOT_SECRET_KEY "$ENV_FILE")"
if [[ -z "$SECRET_KEY" ]]; then
  SECRET_KEY="$(env_fill_empty OPSPILOT_SECRET_KEY "$(gen_secret)")"
  log "generated OPSPILOT_SECRET_KEY"
fi

if [[ -z "$DB_PASSWORD" && $EXTERNAL -eq 0 ]]; then
  DB_PASSWORD="$(gen_password)"
  log "generated local database password"
fi
if [[ -n "$DB_PASSWORD" ]]; then
  env_fill_empty OPSPILOT_DB_PASSWORD "$DB_PASSWORD" >/dev/null
  DB_PASSWORD="$(env_get OPSPILOT_DB_PASSWORD "$ENV_FILE")"
fi

# Master key: file preferred, never next to the ciphertext it protects.
EXISTING_MASTER_INLINE="$(env_get OPSPILOT_MASTER_KEY "$ENV_FILE")"
EXISTING_MASTER_FILE="$(env_get OPSPILOT_MASTER_KEY_FILE "$ENV_FILE")"
if [[ -n "$EXISTING_MASTER_FILE" ]]; then
  MASTER_KEY_FILE="$EXISTING_MASTER_FILE"
fi
if [[ -z "$EXISTING_MASTER_INLINE" ]]; then
  if [[ ! -s "$MASTER_KEY_FILE" ]]; then
    "${INSTALL_DIR}/.venv/bin/python" -c \
      'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())' \
      > "$MASTER_KEY_FILE"
    log "generated master key file ${MASTER_KEY_FILE}"
  fi
  chmod 600 "$MASTER_KEY_FILE"
  env_fill_empty OPSPILOT_MASTER_KEY_FILE "$MASTER_KEY_FILE" >/dev/null
fi

chown "$APP_USER:$APP_USER" "$ENV_FILE" 2>/dev/null || true
[[ -f "$MASTER_KEY_FILE" ]] && chown "$APP_USER:$APP_USER" "$MASTER_KEY_FILE" 2>/dev/null || true
# Only tighten a dedicated config directory, never a shared parent like /opt.
case "$(dirname "$ENV_FILE")" in
  *opspilot*) chmod 700 "$(dirname "$ENV_FILE")" 2>/dev/null || true ;;
esac

# Production fail-fast, checked here with named causes and again by the app
# itself at startup (shared.config Settings validator).
EFFECTIVE_ENV="$(env_get OPSPILOT_ENV "$ENV_FILE")"
if [[ "$EFFECTIVE_ENV" != "production" ]]; then
  warn "OPSPILOT_ENV=${EFFECTIVE_ENV} in ${ENV_FILE} (left untouched). Production must set OPSPILOT_ENV=production — dev exposes /docs and CORS."
else
  [[ ${#SECRET_KEY} -ge 32 ]] || fail "OPSPILOT_SECRET_KEY in ${ENV_FILE} is shorter than 32 characters; replace it and re-run"
  [[ -n "$DB_PASSWORD" ]] || fail "OPSPILOT_DB_PASSWORD is empty in ${ENV_FILE}"
  if [[ -z "$EXISTING_MASTER_INLINE" && ! -s "$MASTER_KEY_FILE" ]]; then
    fail "master key missing: ${MASTER_KEY_FILE} is empty and no OPSPILOT_MASTER_KEY is set"
  fi
fi

# Load env file into this shell without evaluating values.
load_env_file() {
  local line key value
  while IFS= read -r line || [[ -n "$line" ]]; do
    case "$line" in ''|'#'*) continue ;; esac
    key="${line%%=*}"; value="${line#*=}"
    case "$key" in *[!A-Za-z0-9_]*) continue ;; esac
    export "${key}=${value}"
  done < "$ENV_FILE"
}
load_env_file
API_PORT="${OPSPILOT_API_PORT:-$API_PORT}"

# ---------------------------------------------------------------------------
# Database: local install/start + additive create, or external connect check.
# Backup first when the database already holds tables.
# ---------------------------------------------------------------------------
mysql_root() { mysql -uroot "$@"; }

if [[ $EXTERNAL -eq 0 ]]; then
  # OpsPilot migrations use MySQL 8 collations (utf8mb4_0900_ai_ci); MariaDB
  # provides a `mysqld` binary too but cannot run them. Detect it explicitly
  # instead of failing later inside CREATE DATABASE / alembic. We never
  # uninstall it automatically — it may hold other data.
  if command -v mysqld >/dev/null 2>&1 && mysqld --version 2>/dev/null | grep -qi mariadb; then
    fail "local database server is MariaDB ($(mysqld --version)); OpsPilot requires MySQL 8. Either point OPSPILOT_DB_HOST at an external MySQL 8, or remove MariaDB and install mysql-server, then re-run"
  fi
  if ! command -v mysqld >/dev/null 2>&1; then
    apt_install mysql-server
  fi
  if [[ $HAS_SYSTEMD -eq 1 ]]; then
    systemctl enable --now mysql
  else
    if ! mysqladmin ping --silent >/dev/null 2>&1; then
      log "starting MySQL directly (no systemd)"
      mkdir -p /var/run/mysqld && chown mysql:mysql /var/run/mysqld
      (mysqld_safe --user=mysql >/dev/null 2>&1 &)
    fi
  fi
  for _ in $(seq 1 60); do
    mysqladmin ping --silent >/dev/null 2>&1 && break
    sleep 1
  done
  mysqladmin ping --silent >/dev/null 2>&1 || fail "local MySQL did not become ready in 60s"
  log "local MySQL up: $(mysql_root -N -e 'SELECT VERSION()' 2>/dev/null || echo unknown)"
fi

# Table count via the app venv (works for local and external alike).
db_table_count() {
  DB_HOST="$DB_HOST" DB_PORT="$DB_PORT" DB_NAME="$DB_NAME" \
  DB_USER="$DB_USER" DB_PASSWORD="$DB_PASSWORD" \
  "${INSTALL_DIR}/.venv/bin/python" - <<'PY' 2>/dev/null
import os, pymysql
try:
    conn = pymysql.connect(host=os.environ["DB_HOST"], port=int(os.environ["DB_PORT"]),
                           user=os.environ["DB_USER"], password=os.environ["DB_PASSWORD"],
                           connect_timeout=5)
except Exception:
    print("-1"); raise SystemExit
with conn.cursor() as cur:
    cur.execute("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=%s",
                (os.environ["DB_NAME"],))
    print(cur.fetchone()[0])
PY
}

TABLES="$(db_table_count || echo -1)"
if [[ "$TABLES" == "-1" && $EXTERNAL -eq 1 ]]; then
  fail "cannot connect to external MySQL ${DB_HOST}:${DB_PORT} as ${DB_USER} — check host/port, account, password and source-IP whitelist, then re-run"
fi
if [[ "$TABLES" =~ ^[0-9]+$ && "$TABLES" -gt 0 ]]; then
  if command -v mysqldump >/dev/null 2>&1; then
    BACKUP_FILE="${INSTALL_DIR}/backups/${DB_NAME}-$(date +%Y%m%d%H%M%S).sql.gz"
    log "backing up existing database (${TABLES} tables) -> ${BACKUP_FILE}"
    MYSQL_PWD="$DB_PASSWORD" mysqldump -h"$DB_HOST" -P"$DB_PORT" -u"$DB_USER" \
      --single-transaction --routines --triggers "$DB_NAME" | gzip > "$BACKUP_FILE" \
      || fail "database backup failed; aborting before any change"
    log "backup done: $(du -h "$BACKUP_FILE" | cut -f1)"
  else
    fail "database ${DB_NAME} already has ${TABLES} tables but mysqldump is unavailable; install mysql-client (or back up manually) and re-run — refusing to upgrade without a backup"
  fi
fi

if [[ $EXTERNAL -eq 0 ]]; then
  log "creating database/user additively (no drops, no password reset)"
  mysql_root <<SQL
CREATE DATABASE IF NOT EXISTS \`${DB_NAME}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
CREATE USER IF NOT EXISTS '${DB_USER}'@'127.0.0.1' IDENTIFIED BY '${DB_PASSWORD}';
CREATE USER IF NOT EXISTS '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASSWORD}';
GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'127.0.0.1';
GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'localhost';
FLUSH PRIVILEGES;
SQL
else
  # External: create the database only if the account may; otherwise it must
  # already exist (the table-count probe above already proved connectivity).
  DB_HOST="$DB_HOST" DB_PORT="$DB_PORT" DB_NAME="$DB_NAME" \
  DB_USER="$DB_USER" DB_PASSWORD="$DB_PASSWORD" \
  "${INSTALL_DIR}/.venv/bin/python" - <<'PY' || fail "external database ${DB_NAME} does not exist and ${DB_USER} cannot create it; create it (utf8mb4) and re-run"
import os, pymysql
conn = pymysql.connect(host=os.environ["DB_HOST"], port=int(os.environ["DB_PORT"]),
                       user=os.environ["DB_USER"], password=os.environ["DB_PASSWORD"],
                       connect_timeout=5)
name = os.environ["DB_NAME"].replace("`", "")
with conn.cursor() as cur:
    cur.execute("SELECT SCHEMA_NAME FROM information_schema.schemata WHERE SCHEMA_NAME=%s", (name,))
    if cur.fetchone() is None:
        cur.execute(f"CREATE DATABASE `{name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci")
PY
fi

TABLES="$(db_table_count || echo -1)"
[[ "$TABLES" =~ ^[0-9]+$ ]] || fail "database connection check failed after setup (${DB_HOST}:${DB_PORT}/${DB_NAME} as ${DB_USER}); if the local user pre-existed with a different password, align OPSPILOT_DB_PASSWORD in ${ENV_FILE} — this script never resets it"
log "database reachable (${TABLES} tables before migration)"

# ---------------------------------------------------------------------------
# Migrations + bootstrap (idempotent; admin created once, password printed once)
# ---------------------------------------------------------------------------
chown -R "$APP_USER:$APP_USER" "$INSTALL_DIR" "$LOG_DIR" 2>/dev/null || true
chmod 600 "$ENV_FILE"; [[ -f "$MASTER_KEY_FILE" ]] && chmod 600 "$MASTER_KEY_FILE" || true

APP_ENV=(
  OPSPILOT_ENV="${OPSPILOT_ENV:-production}"
  OPSPILOT_API_HOST="${OPSPILOT_API_HOST:-127.0.0.1}"
  OPSPILOT_API_PORT="$API_PORT"
  OPSPILOT_DB_HOST="$DB_HOST" OPSPILOT_DB_PORT="$DB_PORT"
  OPSPILOT_DB_NAME="$DB_NAME" OPSPILOT_DB_USER="$DB_USER"
  OPSPILOT_DB_PASSWORD="$DB_PASSWORD"
  OPSPILOT_SECRET_KEY="$SECRET_KEY"
  OPSPILOT_MASTER_KEY_FILE="${OPSPILOT_MASTER_KEY_FILE:-}"
  OPSPILOT_MASTER_KEY="${OPSPILOT_MASTER_KEY:-}"
  HOME="$INSTALL_DIR" PATH="${INSTALL_DIR}/.venv/bin:/usr/local/bin:/usr/bin:/bin"
)
# Exported, then inherited via runuser -p: secrets must never appear in a
# process command line (visible to every local user via ps).
RUNUSER_BIN="$(command -v runuser || true)"
for _kv in "${APP_ENV[@]}"; do
  case "$_kv" in OPSPILOT_*|HOME=*) export "$_kv" ;; esac
done
run_as_app() {
  if [[ -n "$RUNUSER_BIN" ]]; then
    "$RUNUSER_BIN" -u "$APP_USER" -p -- env PATH="${INSTALL_DIR}/.venv/bin:/usr/local/bin:/usr/bin:/bin" "$@"
  else
    env PATH="${INSTALL_DIR}/.venv/bin:/usr/local/bin:/usr/bin:/bin" "$@"
  fi
}

log "running migrations (alembic upgrade head)"
(cd "$INSTALL_DIR" && run_as_app "${INSTALL_DIR}/.venv/bin/alembic" upgrade head)

ADMIN_PASSWORD="${OPSPILOT_BOOTSTRAP_PASSWORD:-}"
GENERATED_ADMIN=0
if [[ -z "$ADMIN_PASSWORD" ]]; then
  ADMIN_PASSWORD="$(gen_password)"
  GENERATED_ADMIN=1
fi
BOOTSTRAP_LOG="$(mktemp)"
log "bootstrapping permissions/roles/admin (idempotent)"
(cd "$INSTALL_DIR" && export OPSPILOT_BOOTSTRAP_PASSWORD="$ADMIN_PASSWORD" && \
  run_as_app "${INSTALL_DIR}/.venv/bin/python" scripts/bootstrap.py) >"$BOOTSTRAP_LOG" 2>&1 \
  || { cat "$BOOTSTRAP_LOG" >&2; fail "bootstrap failed (see above)"; }
ADMIN_CREATED=0
grep -q "bootstrap.admin_created" "$BOOTSTRAP_LOG" && ADMIN_CREATED=1
rm -f "$BOOTSTRAP_LOG"

# ---------------------------------------------------------------------------
# Nginx: frontend + /api reverse proxy, loopback by default
# ---------------------------------------------------------------------------
NGINX_OK=0
if [[ -z "${SKIP_NGINX:-}" && -f "${WEB_ROOT}/index.html" ]]; then
  command -v nginx >/dev/null 2>&1 || apt_install nginx || warn "nginx install failed; frontend left in ${WEB_ROOT}"
  if command -v nginx >/dev/null 2>&1; then
    NGINX_CONF="/etc/nginx/sites-available/opspilot"
    if [[ ! -d /etc/nginx/sites-available ]]; then
      NGINX_CONF="/etc/nginx/conf.d/opspilot.conf"
    fi
    cat > "$NGINX_CONF" <<EOF
server {
    listen ${BIND_ADDR}:${HTTP_PORT};
    server_name _;
    root ${WEB_ROOT};
    index index.html;
    location = /index.html { add_header Cache-Control "no-store"; }
    location /assets/ { add_header Cache-Control "public, max-age=31536000, immutable"; }
    location /api/ {
        proxy_pass http://127.0.0.1:${API_PORT};
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_read_timeout 3600s;
    }
    location = /healthz { proxy_pass http://127.0.0.1:${API_PORT}; }
    location = /readyz { proxy_pass http://127.0.0.1:${API_PORT}; }
    location / { try_files \$uri \$uri/ /index.html; }
}
EOF
    if [[ -d /etc/nginx/sites-enabled ]]; then
      ln -sf "$NGINX_CONF" /etc/nginx/sites-enabled/opspilot
    fi
    if nginx -t >/dev/null 2>&1; then
      NGINX_OK=1
      if [[ $HAS_SYSTEMD -eq 1 ]]; then
        systemctl enable nginx >/dev/null 2>&1 || true
        systemctl restart nginx || warn "nginx restart failed; check: systemctl status nginx"
      else
        if [[ -f /run/nginx.pid ]] && kill -0 "$(cat /run/nginx.pid)" 2>/dev/null; then
          nginx -s reload || warn "nginx reload failed"
        else
          nginx || warn "nginx start failed"
        fi
      fi
    else
      warn "nginx -t failed; config left at ${NGINX_CONF} for inspection"
      nginx -t || true
    fi
  fi
fi

# ---------------------------------------------------------------------------
# Services: systemd units (paths substituted) or direct processes
# ---------------------------------------------------------------------------
write_unit() { # name description execstart extra-after
  local name="$1" desc="$2" execstart="$3"
  local mysql_requires=""
  if [[ $EXTERNAL -eq 0 ]]; then
    mysql_requires=$'After=network-online.target mysql.service\nRequires=mysql.service'
  else
    mysql_requires=$'After=network-online.target'
  fi
  cat > "/etc/systemd/system/${name}.service" <<EOF
[Unit]
Description=${desc}
Documentation=file://${INSTALL_DIR}/README.md
${mysql_requires}
Wants=network-online.target

[Service]
Type=exec
User=${APP_USER}
Group=${APP_USER}
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${ENV_FILE}
Environment=PYTHONUNBUFFERED=1
ExecStart=${execstart}
Restart=on-failure
RestartSec=5s
TimeoutStopSec=60s
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true
MemoryDenyWriteExecute=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
ReadWritePaths=${LOG_DIR} ${INSTALL_DIR}/data
UMask=0077
KillSignal=SIGTERM
KillMode=mixed

[Install]
WantedBy=multi-user.target
EOF
}

if [[ $HAS_SYSTEMD -eq 1 ]]; then
  write_unit opspilot-api "OpsPilot API (FastAPI control plane)" \
    "${INSTALL_DIR}/.venv/bin/python -m uvicorn backend.app.main:app --host \${OPSPILOT_API_HOST} --port \${OPSPILOT_API_PORT}"
  write_unit opspilot-worker "OpsPilot Worker (task executor)" \
    "${INSTALL_DIR}/.venv/bin/python -m worker.main"
  systemctl daemon-reload
  systemctl enable opspilot-api opspilot-worker >/dev/null
  systemctl restart opspilot-api opspilot-worker
  log "systemd services restarted: opspilot-api opspilot-worker"
else
  log "starting API/worker directly (no systemd); logs in ${INSTALL_DIR}/data/"
  mkdir -p "${INSTALL_DIR}/data"
  chown -R "$APP_USER:$APP_USER" "${INSTALL_DIR}/data"
  (
    cd "$INSTALL_DIR"
    nohup "$RUNUSER_BIN" -u "$APP_USER" -p -- env PATH="${INSTALL_DIR}/.venv/bin:/usr/local/bin:/usr/bin:/bin" "${INSTALL_DIR}/.venv/bin/python" -m uvicorn backend.app.main:app \
      --host 127.0.0.1 --port "$API_PORT" \
      >>"${INSTALL_DIR}/data/api.log" 2>&1 < /dev/null &
    echo $! > "${INSTALL_DIR}/data/api.pid"
    nohup "$RUNUSER_BIN" -u "$APP_USER" -p -- env PATH="${INSTALL_DIR}/.venv/bin:/usr/local/bin:/usr/bin:/bin" "${INSTALL_DIR}/.venv/bin/python" -m worker.main \
      >>"${INSTALL_DIR}/data/worker.log" 2>&1 < /dev/null &
    echo $! > "${INSTALL_DIR}/data/worker.pid"
  )
fi

# ---------------------------------------------------------------------------
# Health check: direct backend is authoritative; nginx entry is advisory
# ---------------------------------------------------------------------------
HEALTH_OK=0
for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:${API_PORT}/healthz" >/dev/null 2>&1; then
    HEALTH_OK=1; break
  fi
  sleep 1
done
if [[ $HEALTH_OK -eq 1 ]]; then
  log "healthz: $(curl -fsS "http://127.0.0.1:${API_PORT}/healthz")"
  log "readyz:  $(curl -fsS "http://127.0.0.1:${API_PORT}/readyz" || echo 'not ready')"
else
  if [[ $HAS_SYSTEMD -eq 1 ]]; then
    systemctl --no-pager --full status opspilot-api | head -n 20 || true
    journalctl -u opspilot-api -n 30 --no-pager || true
  else
    tail -n 30 "${INSTALL_DIR}/data/api.log" || true
  fi
  fail "backend health check failed on 127.0.0.1:${API_PORT}/healthz (see logs above)"
fi

if [[ $NGINX_OK -eq 1 ]]; then
  FRONTEND_OK=0
  for _ in $(seq 1 15); do
    if curl -fsS "http://${BIND_ADDR}:${HTTP_PORT}/" >/dev/null 2>&1; then
      FRONTEND_OK=1; break
    fi
    sleep 1
  done
  if [[ $FRONTEND_OK -eq 1 ]]; then
    log "frontend reachable: http://${BIND_ADDR}:${HTTP_PORT}/"
  else
    tail -n 10 /var/log/nginx/error.log 2>/dev/null || true
    fail "nginx entry http://${BIND_ADDR}:${HTTP_PORT}/ not serving the frontend (backend is healthy; see nginx error log above)"
  fi
fi

echo
log "done."
log "  install dir : ${INSTALL_DIR}"
log "  env file    : ${ENV_FILE} (600, existing values never overwritten)"
log "  master key  : ${MASTER_KEY_FILE} (600 — back this up separately; losing it loses stored credentials)"
log "  API         : http://127.0.0.1:${API_PORT} (loopback only)"
if [[ $NGINX_OK -eq 1 ]]; then
  log "  frontend    : http://${BIND_ADDR}:${HTTP_PORT}/"
  if [[ "$BIND_ADDR" == "127.0.0.1" ]]; then
    log "                loopback only by design — front it with your TLS reverse proxy, or re-run with BIND_ADDR=0.0.0.0"
  fi
fi
if [[ $ADMIN_CREATED -eq 1 ]]; then
  if [[ $GENERATED_ADMIN -eq 1 ]]; then
    log "  admin login : admin / ${ADMIN_PASSWORD}   <-- generated, shown once, change after first login"
  else
    log "  admin login : admin / (password you supplied)"
  fi
else
  log "  admin login : existing admin kept (password unchanged)"
fi
if [[ $HAS_SYSTEMD -eq 1 ]]; then
  log "  manage      : systemctl status opspilot-api opspilot-worker"
else
  log "  manage      : pidfiles/logs in ${INSTALL_DIR}/data/ (no systemd on this host)"
fi
log "  upgrade     : re-run this script (backs up DB first, keeps env/data)"
