package authwatch

// AuthWatchCollectorScript is a static, read-only POSIX sh collector for
// Linux authentication logs, wtmp login history, /etc/passwd accounts, and
// brute-force guard status (Fail2ban, CrowdSec, CSF/LFD).
//
// Security guarantees:
//   - Zero user input interpolation (pure Go constant).
//   - Zero sudo, zero temporary files, zero outbound network calls.
//   - Zero mistyped-password leak: failed login rows emit ONLY time bucket,
//     event kind, and source IP — never the raw log line or failed username.
//   - Bounded log reads (24h journalctl -n 1000 or tail -n 1500) and MOTD-safe
//     SUAR_AUTH_BEGIN / SUAR_AUTH_END framing.
const AuthWatchCollectorScript = `
printf 'SUAR_AUTH_BEGIN\n'
NOW_EPOCH="$(date -u +%s 2>/dev/null || echo 0)"
NOW_LOCAL_YM="$(date +%b\ %e\ %H\ %M 2>/dev/null || echo '')"
printf 'SUAR_AUTH_NOW_EPOCH=%s\n' "$NOW_EPOCH"

suar_auth_awk_unix() {
  awk -v now="$1" '
    BEGIN { acc_n = 0; ua_n = 0; }
    {
      ts = $1 + 0
      if (now > 0 && ts > 0 && (now - ts) > 86400) next
      bucket = "24h"
      if (now > 0 && ts > 0 && (now - ts) <= 3600) bucket = "1h"

      if ($0 ~ /sshd(\[[0-9]+\])?:/ && $0 ~ /Accepted[[:space:]]+/) {
        line = $0
        sub(/^.*Accepted[[:space:]]+/, "", line)
        n = split(line, f, /[[:space:]]+/)
        method = f[1]
        user = ""
        ip = ""
        for (i = 2; i <= n; i++) {
          if (f[i] == "for" && i + 1 <= n) {
            user = f[i + 1]
          } else if (f[i] == "from" && i + 1 <= n) {
            ip = f[i + 1]
            break
          }
        }
        if (user != "" && ip != "") {
          acc_n++
          acc_buf[acc_n] = sprintf("SUAR_AUTH_ACC\t%d\t%s\t%s\t%s", ts, user, method, ip)
        }
        next
      }

      if ($0 ~ /sshd(\[[0-9]+\])?:/ && ($0 ~ /Failed password/ || $0 ~ /Invalid user/ || $0 ~ /maximum authentication attempts/)) {
        kind = "failed"
        if ($0 ~ /Invalid user/ || $0 ~ /invalid user/) kind = "invalid_user"
        line = $0
        if (sub(/^.*from[[:space:]]+/, "", line) > 0) {
          split(line, f, /[[:space:]]+/)
          ip = f[1]
          if (ip != "") {
            printf "SUAR_AUTH_FAIL\t%s\t%s\t%s\n", bucket, kind, ip
          }
        }
        next
      }

      if (($0 ~ /useradd/ || $0 ~ /adduser/) && $0 ~ /new user:/) {
        if (ua_n < 20) {
          uname = ""
          uid = ""
          line = $0
          if (match(line, /name=[^,[:space:]]+/)) {
            uname = substr(line, RSTART + 5, RLENGTH - 5)
          }
          if (match(line, /UID=[0-9]+/)) {
            uid = substr(line, RSTART + 4, RLENGTH - 4)
          }
          if (uname != "" && uid != "") {
            ua_n++
            printf "SUAR_AUTH_USERADD\t%s\t%s\n", uname, uid
          }
        }
      }
    }
    END {
      start = acc_n - 49
      if (start < 1) start = 1
      for (i = start; i <= acc_n; i++) {
        print acc_buf[i]
      }
    }
  '
}

suar_auth_awk_syslog() {
  awk -v now_ymd="$(date -u +%Y-%m-%d 2>/dev/null || echo '')" \
      -v now_hm="$(date -u +%H:%M 2>/dev/null || echo '')" \
      -v now_mon="$(date +%b 2>/dev/null || echo '')" \
      -v now_day="$(date +%d 2>/dev/null || echo '')" \
      -v now_hr="$(date +%H 2>/dev/null || echo '')" \
      -v now_min="$(date +%M 2>/dev/null || echo '')" '
    function calc_bucket(tok1, tok2, tok3,   hm, h, m, curm, logm, diff) {
      if (tok1 ~ /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}/) {
        if (now_ymd != "" && substr(tok1, 1, 10) == now_ymd) {
          h = substr(tok1, 12, 2) + 0
          m = substr(tok1, 15, 2) + 0
          split(now_hm, hm, ":")
          curm = (hm[1] + 0) * 60 + (hm[2] + 0)
          logm = h * 60 + m
          diff = curm - logm
          if (diff >= 0 && diff <= 60) return "1h"
        }
        return "24h"
      }
      if (now_mon != "" && tok1 == now_mon && (tok2 + 0) == (now_day + 0) && tok3 ~ /^[0-9]{2}:[0-9]{2}/) {
        h = substr(tok3, 1, 2) + 0
        m = substr(tok3, 4, 2) + 0
        curm = (now_hr + 0) * 60 + (now_min + 0)
        logm = h * 60 + m
        diff = curm - logm
        if (diff >= 0 && diff <= 60) return "1h"
      }
      return "24h"
    }
    BEGIN { acc_n = 0; ua_n = 0; }
    {
      bucket = calc_bucket($1, $2, $3)
      ts_tok = $1
      if ($1 !~ /^[0-9]{4}-[0-9]{2}-[0-9]{2}T/) {
        ts_tok = $1 " " $2 " " $3
      }

      if ($0 ~ /sshd(\[[0-9]+\])?:/ && $0 ~ /Accepted[[:space:]]+/) {
        line = $0
        sub(/^.*Accepted[[:space:]]+/, "", line)
        n = split(line, f, /[[:space:]]+/)
        method = f[1]
        user = ""
        ip = ""
        for (i = 2; i <= n; i++) {
          if (f[i] == "for" && i + 1 <= n) {
            user = f[i + 1]
          } else if (f[i] == "from" && i + 1 <= n) {
            ip = f[i + 1]
            break
          }
        }
        if (user != "" && ip != "") {
          acc_n++
          acc_buf[acc_n] = sprintf("SUAR_AUTH_ACC\t%s\t%s\t%s\t%s", ts_tok, user, method, ip)
        }
        next
      }

      if ($0 ~ /sshd(\[[0-9]+\])?:/ && ($0 ~ /Failed password/ || $0 ~ /Invalid user/ || $0 ~ /maximum authentication attempts/)) {
        kind = "failed"
        if ($0 ~ /Invalid user/ || $0 ~ /invalid user/) kind = "invalid_user"
        line = $0
        if (sub(/^.*from[[:space:]]+/, "", line) > 0) {
          split(line, f, /[[:space:]]+/)
          ip = f[1]
          if (ip != "") {
            printf "SUAR_AUTH_FAIL\t%s\t%s\t%s\n", bucket, kind, ip
          }
        }
        next
      }

      if (($0 ~ /useradd/ || $0 ~ /adduser/) && $0 ~ /new user:/) {
        if (ua_n < 20) {
          uname = ""
          uid = ""
          line = $0
          if (match(line, /name=[^,[:space:]]+/)) {
            uname = substr(line, RSTART + 5, RLENGTH - 5)
          }
          if (match(line, /UID=[0-9]+/)) {
            uid = substr(line, RSTART + 4, RLENGTH - 4)
          }
          if (uname != "" && uid != "") {
            ua_n++
            printf "SUAR_AUTH_USERADD\t%s\t%s\n", uname, uid
          }
        }
      }
    }
    END {
      start = acc_n - 49
      if (start < 1) start = 1
      for (i = start; i <= acc_n; i++) {
        print acc_buf[i]
      }
    }
  '
}

LOG_SOURCE="wtmp_only"
LOG_RESTRICTED="yes"

if command -v journalctl >/dev/null 2>&1 && journalctl -u ssh -u sshd --since "24 hours ago" -n 1 --no-pager -o short-unix 2>/dev/null | grep -q .; then
  LOG_SOURCE="journalctl"
  LOG_RESTRICTED="no"
  printf 'SUAR_AUTH_LOG_SOURCE=%s\nSUAR_AUTH_LOG_RESTRICTED=%s\n' "$LOG_SOURCE" "$LOG_RESTRICTED"
  journalctl -u ssh -u sshd --since "24 hours ago" -n 1000 --no-pager -o short-unix 2>/dev/null | suar_auth_awk_unix "$NOW_EPOCH"
elif [ -r /var/log/auth.log ]; then
  LOG_SOURCE="auth.log"
  LOG_RESTRICTED="no"
  printf 'SUAR_AUTH_LOG_SOURCE=%s\nSUAR_AUTH_LOG_RESTRICTED=%s\n' "$LOG_SOURCE" "$LOG_RESTRICTED"
  tail -n 1500 /var/log/auth.log 2>/dev/null | suar_auth_awk_syslog
elif [ -r /var/log/secure ]; then
  LOG_SOURCE="secure"
  LOG_RESTRICTED="no"
  printf 'SUAR_AUTH_LOG_SOURCE=%s\nSUAR_AUTH_LOG_RESTRICTED=%s\n' "$LOG_SOURCE" "$LOG_RESTRICTED"
  tail -n 1500 /var/log/secure 2>/dev/null | suar_auth_awk_syslog
elif [ -r /var/log/messages ]; then
  LOG_SOURCE="messages"
  LOG_RESTRICTED="no"
  printf 'SUAR_AUTH_LOG_SOURCE=%s\nSUAR_AUTH_LOG_RESTRICTED=%s\n' "$LOG_SOURCE" "$LOG_RESTRICTED"
  tail -n 1500 /var/log/messages 2>/dev/null | suar_auth_awk_syslog
else
  printf 'SUAR_AUTH_LOG_SOURCE=%s\nSUAR_AUTH_LOG_RESTRICTED=%s\n' "$LOG_SOURCE" "$LOG_RESTRICTED"
fi

if command -v last >/dev/null 2>&1; then
  (last -n 30 -i --time-format iso 2>/dev/null || last -n 30 -i 2>/dev/null || true) | awk '
    NF >= 4 {
      u = $1
      if (u == "" || u == "reboot" || u == "shutdown" || u == "wtmp" || u == "btmp") next
      ip = $3
      ts = $4
      if (ip !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && ip !~ /:/) next
      if (ip == "0.0.0.0") next
      printf "SUAR_AUTH_WTMP\t%s\t%s\t%s\n", u, ip, ts
    }
  '
fi

printf 'SUAR_AUTH_PASSWD_BEGIN\n'
if [ -r /etc/passwd ]; then
  awk -F: '
    NF >= 7 {
      uid = $3 + 0
      sh = $7
      if (uid == 0 || uid >= 1000 || (sh != "" && sh !~ /(nologin|false|sync|halt|shutdown)$/)) {
        n++
        if (n <= 200) printf "%s\t%d\t%s\n", $1, uid, sh
      }
    }
  ' /etc/passwd 2>/dev/null
fi
printf 'SUAR_AUTH_PASSWD_END\n'

suar_svc_active() {
  svc="$1"
  if command -v systemctl >/dev/null 2>&1; then
    st="$(systemctl is-active "$svc" 2>/dev/null || true)"
    [ "$st" = "active" ] && return 0
  fi
  if command -v rc-service >/dev/null 2>&1; then
    rc-service "$svc" status >/dev/null 2>&1 && return 0
  fi
  if command -v service >/dev/null 2>&1; then
    service "$svc" status >/dev/null 2>&1 && return 0
  fi
  return 1
}

GUARD_ENGINE="none"
GUARD_ACTIVE="no"
GUARD_RESTRICTED="no"
GUARD_BANNED="0"
GUARD_JAILS=""
GUARD_NOTE=""

if suar_svc_active fail2ban; then
  GUARD_ENGINE="fail2ban"
  GUARD_ACTIVE="yes"
  if command -v fail2ban-client >/dev/null 2>&1; then
    F2B_OUT="$(fail2ban-client status 2>/dev/null || true)"
    if [ -n "$F2B_OUT" ]; then
      GUARD_JAILS="$(printf '%s\n' "$F2B_OUT" | awk -F'Jail list:' 'NF>1 { gsub(/[[:space:]]+/, "", $2); print $2; exit }')"
      TOTAL_BAN=0
      OLD_IFS="$IFS"
      IFS=','
      for j in $GUARD_JAILS; do
        [ -z "$j" ] && continue
        jb="$(fail2ban-client status "$j" 2>/dev/null | awk -F'Currently banned:' 'NF>1 { gsub(/[^0-9]/, "", $2); print $2; exit }')"
        [ -n "$jb" ] && TOTAL_BAN=$((TOTAL_BAN + jb))
      done
      IFS="$OLD_IFS"
      GUARD_BANNED="$TOTAL_BAN"
    else
      GUARD_RESTRICTED="yes"
      GUARD_NOTE="fail2ban socket requires elevated permissions"
    fi
  else
    GUARD_RESTRICTED="yes"
    GUARD_NOTE="fail2ban-client unavailable"
  fi
elif suar_svc_active crowdsec; then
  GUARD_ENGINE="crowdsec"
  GUARD_ACTIVE="yes"
  if command -v cscli >/dev/null 2>&1; then
    CS_OUT="$(cscli decisions list -o raw 2>/dev/null || true)"
    if [ -n "$CS_OUT" ]; then
      GUARD_BANNED="$(printf '%s\n' "$CS_OUT" | awk 'NR>1 && NF>0 { c++ } END { print c+0 }')"
    else
      GUARD_RESTRICTED="yes"
      GUARD_NOTE="cscli requires elevated permissions"
    fi
  else
    GUARD_RESTRICTED="yes"
    GUARD_NOTE="cscli unavailable"
  fi
elif suar_svc_active lfd; then
  GUARD_ENGINE="lfd"
  GUARD_ACTIVE="yes"
  if [ -r /etc/csf/csf.deny ]; then
    GUARD_BANNED="$(awk '!/^[[:space:]]*#/ && NF>0 { c++ } END { print c+0 }' /etc/csf/csf.deny 2>/dev/null || echo 0)"
  else
    GUARD_RESTRICTED="yes"
    GUARD_NOTE="/etc/csf/csf.deny requires elevated permissions"
  fi
fi

printf 'SUAR_AUTH_GUARD_ENGINE=%s\n' "$GUARD_ENGINE"
printf 'SUAR_AUTH_GUARD_ACTIVE=%s\n' "$GUARD_ACTIVE"
printf 'SUAR_AUTH_GUARD_RESTRICTED=%s\n' "$GUARD_RESTRICTED"
printf 'SUAR_AUTH_GUARD_BANNED=%s\n' "$GUARD_BANNED"
printf 'SUAR_AUTH_GUARD_JAILS=%s\n' "$GUARD_JAILS"
printf 'SUAR_AUTH_GUARD_NOTE=%s\n' "$GUARD_NOTE"
printf 'SUAR_AUTH_END\n'
`
