package hardening

// HardeningCollectorScript is a strictly static, read-only POSIX sh collector
// designed for non-root execution across Debian/Ubuntu, RHEL/Alma/Rocky,
// Alpine/BusyBox, and WHM/cPanel/DirectAdmin/CloudLinux hosts.
//
// Security invariants:
//   - Never interpolated with user input (compile-time Go constant only).
//   - Never invokes sudo, never writes temp files, never initiates network I/O.
//   - Never prints raw /etc/shadow, /etc/sudoers, or password hashes.
//   - Output is framed strictly between SUAR_SEC_BEGIN and SUAR_SEC_END so
//     MOTD banners and login messages are safely ignored by the parser.
const HardeningCollectorScript = `sh -c '
printf "SUAR_SEC_BEGIN\n"

# 1. OS Pretty Name
os_pretty=""
if [ -r /etc/os-release ]; then
  os_pretty=$(awk -F= '\''$1=="PRETTY_NAME"{v=$2; gsub(/^["'\'']|["'\'']$/, "", v); print v; exit}'\'' /etc/os-release 2>/dev/null)
fi
printf "SUAR_SEC_OS_PRETTY=%s\n" "$os_pretty"

# 2. /proc visibility (hidepid / CageFS)
if [ -r /proc/1/stat ]; then
  printf "SUAR_SEC_PROC_RESTRICTED=no\n"
else
  printf "SUAR_SEC_PROC_RESTRICTED=yes\n"
fi

# 3. SSH configuration (prefer sshd -T, fallback to readable sshd_config + sshd_config.d)
ssh_pr="restricted"
ssh_pa="restricted"
ssh_ep="restricted"
ssh_ma="restricted"
ssh_x11="restricted"

sshd_bin=""
if command -v sshd >/dev/null 2>&1; then
  sshd_bin=$(command -v sshd)
elif [ -x /usr/sbin/sshd ]; then
  sshd_bin="/usr/sbin/sshd"
elif [ -x /sbin/sshd ]; then
  sshd_bin="/sbin/sshd"
fi

sshd_out=""
if [ -n "$sshd_bin" ]; then
  sshd_out=$("$sshd_bin" -T 2>/dev/null || true)
fi

if [ -n "$sshd_out" ]; then
  ssh_pr=$(printf "%s\n" "$sshd_out" | awk '\''tolower($1)=="permitrootlogin"{print tolower($2); exit}'\'')
  ssh_pa=$(printf "%s\n" "$sshd_out" | awk '\''tolower($1)=="passwordauthentication"{print tolower($2); exit}'\'')
  ssh_ep=$(printf "%s\n" "$sshd_out" | awk '\''tolower($1)=="permitemptypasswords"{print tolower($2); exit}'\'')
  ssh_ma=$(printf "%s\n" "$sshd_out" | awk '\''tolower($1)=="maxauthtries"{print $2; exit}'\'')
  ssh_x11=$(printf "%s\n" "$sshd_out" | awk '\''tolower($1)=="x11forwarding"{print tolower($2); exit}'\'')
elif [ -r /etc/ssh/sshd_config ]; then
  ssh_files=""
  if [ -d /etc/ssh/sshd_config.d ]; then
    for f in /etc/ssh/sshd_config.d/*.conf; do
      [ -r "$f" ] && ssh_files="$ssh_files $f"
    done
  fi
  ssh_files="$ssh_files /etc/ssh/sshd_config"
  ssh_pr=$(awk '\''/^[[:space:]]*#/ || /^[[:space:]]*$/ {next} tolower($1)=="permitrootlogin"{print tolower($2); exit}'\'' $ssh_files 2>/dev/null)
  ssh_pa=$(awk '\''/^[[:space:]]*#/ || /^[[:space:]]*$/ {next} tolower($1)=="passwordauthentication"{print tolower($2); exit}'\'' $ssh_files 2>/dev/null)
  ssh_ep=$(awk '\''/^[[:space:]]*#/ || /^[[:space:]]*$/ {next} tolower($1)=="permitemptypasswords"{print tolower($2); exit}'\'' $ssh_files 2>/dev/null)
  ssh_ma=$(awk '\''/^[[:space:]]*#/ || /^[[:space:]]*$/ {next} tolower($1)=="maxauthtries"{print $2; exit}'\'' $ssh_files 2>/dev/null)
  ssh_x11=$(awk '\''/^[[:space:]]*#/ || /^[[:space:]]*$/ {next} tolower($1)=="x11forwarding"{print tolower($2); exit}'\'' $ssh_files 2>/dev/null)
  [ -z "$ssh_pr" ] && ssh_pr="prohibit-password"
  [ -z "$ssh_pa" ] && ssh_pa="yes"
  [ -z "$ssh_ep" ] && ssh_ep="no"
  [ -z "$ssh_ma" ] && ssh_ma="6"
  [ -z "$ssh_x11" ] && ssh_x11="no"
fi

printf "SUAR_SEC_SSH_PERMIT_ROOT=%s\n" "${ssh_pr:-restricted}"
printf "SUAR_SEC_SSH_PASSWORD_AUTH=%s\n" "${ssh_pa:-restricted}"
printf "SUAR_SEC_SSH_EMPTY_PASSWORDS=%s\n" "${ssh_ep:-restricted}"
printf "SUAR_SEC_SSH_MAX_AUTH_TRIES=%s\n" "${ssh_ma:-restricted}"
printf "SUAR_SEC_SSH_X11_FORWARDING=%s\n" "${ssh_x11:-restricted}"

# 4. Accounts: extra UID 0 accounts (no password hashes, max 8 sanitized names)
if [ -r /etc/passwd ]; then
  uid0_cnt=$(awk -F: '\''$1 != "" && substr($1,1,1) != "#" && $3 == "0" && $1 != "root" {c++} END {print c+0}'\'' /etc/passwd 2>/dev/null)
  uid0_users=$(awk -F: '\''$1 != "" && substr($1,1,1) != "#" && $3 == "0" && $1 != "root" && c < 8 {if (c>0) printf ","; printf "%s", $1; c++}'\'' /etc/passwd 2>/dev/null)
  printf "SUAR_SEC_EXTRA_UID0_COUNT=%s\n" "${uid0_cnt:-0}"
  printf "SUAR_SEC_EXTRA_UID0_USERS=%s\n" "$uid0_users"
else
  printf "SUAR_SEC_EXTRA_UID0_COUNT=restricted\n"
  printf "SUAR_SEC_EXTRA_UID0_USERS=\n"
fi

# 5. Accounts: empty shadow password count ONLY (never print /etc/shadow content)
if [ -r /etc/shadow ]; then
  shadow_empty=$(awk -F: '\''$1 != "" && substr($1,1,1) != "#" && $2 == "" {c++} END {print c+0}'\'' /etc/shadow 2>/dev/null)
  printf "SUAR_SEC_SHADOW_EMPTY=%s\n" "${shadow_empty:-0}"
else
  printf "SUAR_SEC_SHADOW_EMPTY=restricted\n"
fi

# 6. Accounts: sudoers NOPASSWD ALL detection ONLY (never print raw sudoers)
sudo_checked=0
sudo_found=0
if [ -r /etc/sudoers ]; then
  sudo_checked=1
  if awk '\''/^[[:space:]]*#/ || /^[[:space:]]*$/ {next} /NOPASSWD/ && /ALL/ {found=1; exit} END {exit !found}'\'' /etc/sudoers 2>/dev/null; then
    sudo_found=1
  fi
fi
if [ -d /etc/sudoers.d ] && [ -r /etc/sudoers.d ]; then
  for f in /etc/sudoers.d/*; do
    [ -f "$f" ] && [ -r "$f" ] || continue
    sudo_checked=1
    if awk '\''/^[[:space:]]*#/ || /^[[:space:]]*$/ {next} /NOPASSWD/ && /ALL/ {found=1; exit} END {exit !found}'\'' "$f" 2>/dev/null; then
      sudo_found=1
      break
    fi
  done
fi
if [ "$sudo_found" -eq 1 ]; then
  printf "SUAR_SEC_SUDO_NOPASSWD_ALL=yes\n"
elif [ "$sudo_checked" -eq 1 ]; then
  printf "SUAR_SEC_SUDO_NOPASSWD_ALL=no\n"
else
  printf "SUAR_SEC_SUDO_NOPASSWD_ALL=restricted\n"
fi

# 7. Firewall (csf, ufw, firewalld, nftables, iptables)
fw_state="inactive"
fw_restricted=0
if [ -r /etc/csf/csf.conf ]; then
  csf_testing=$(awk -F= '\''/^[[:space:]]*TESTING[[:space:]]*=/ {v=$2; gsub(/[[:space:]"'\'']/, "", v); print v; exit}'\'' /etc/csf/csf.conf 2>/dev/null)
  if [ "$csf_testing" = "0" ]; then
    if (command -v systemctl >/dev/null 2>&1 && systemctl is-active lfd >/dev/null 2>&1) || [ -f /var/run/lfd.pid ] || [ -f /etc/csf/csf.allow ]; then
      fw_state="active:csf"
    fi
  fi
fi
if [ "$fw_state" = "inactive" ] && command -v ufw >/dev/null 2>&1; then
  ufw_out=$(ufw status 2>&1 || true)
  case "$ufw_out" in
    *"Status: active"*) fw_state="active:ufw" ;;
    *"Status: inactive"*) fw_state="inactive" ;;
    *)
      if [ -r /etc/ufw/ufw.conf ] && grep -Eq "^[[:space:]]*ENABLED=yes" /etc/ufw/ufw.conf 2>/dev/null; then
        fw_state="active:ufw"
      else
        fw_restricted=1
      fi
      ;;
  esac
fi
if [ "$fw_state" = "inactive" ] && command -v firewall-cmd >/dev/null 2>&1; then
  fd_out=$(firewall-cmd --state 2>&1 || true)
  if [ "$fd_out" = "running" ]; then
    fw_state="active:firewalld"
  elif command -v systemctl >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then
    fw_state="active:firewalld"
  fi
fi
if [ "$fw_state" = "inactive" ] && command -v nft >/dev/null 2>&1; then
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active nftables >/dev/null 2>&1; then
    fw_state="active:nftables"
  else
    nft_out=$(nft list ruleset 2>/dev/null || true)
    if [ -n "$nft_out" ]; then
      fw_state="active:nftables"
    else
      fw_restricted=1
    fi
  fi
fi
if [ "$fw_state" = "inactive" ] && command -v iptables >/dev/null 2>&1; then
  ipt_out=$(iptables -S INPUT 2>/dev/null || true)
  if [ -n "$ipt_out" ]; then
    if printf "%s\n" "$ipt_out" | grep -Eq "^(-P INPUT (DROP|REJECT)|-A INPUT )" 2>/dev/null; then
      fw_state="active:iptables"
    fi
  else
    fw_restricted=1
  fi
fi
if [ "$fw_state" = "inactive" ] && [ "$fw_restricted" -eq 1 ]; then
  fw_state="restricted"
fi
printf "SUAR_SEC_FIREWALL=%s\n" "$fw_state"

# 8. Kernel sysctl (direct /proc/sys reads)
read_sysctl() {
  if [ -r "$1" ]; then
    tr -d "[:space:]" < "$1" 2>/dev/null
  else
    printf "restricted"
  fi
}
printf "SUAR_SEC_SYSCTL_SYNCOOKIES=%s\n" "$(read_sysctl /proc/sys/net/ipv4/tcp_syncookies)"
printf "SUAR_SEC_SYSCTL_ACCEPT_REDIRECTS=%s\n" "$(read_sysctl /proc/sys/net/ipv4/conf/all/accept_redirects)"
printf "SUAR_SEC_SYSCTL_DMESG_RESTRICT=%s\n" "$(read_sysctl /proc/sys/kernel/dmesg_restrict)"
printf "SUAR_SEC_SYSCTL_KPTR_RESTRICT=%s\n" "$(read_sysctl /proc/sys/kernel/kptr_restrict)"

# 9. MAC (SELinux / AppArmor)
mac_state="none"
if command -v getenforce >/dev/null 2>&1; then
  ge=$(getenforce 2>/dev/null | tr "A-Z" "a-z")
  case "$ge" in
    enforcing) mac_state="selinux:enforcing" ;;
    permissive) mac_state="selinux:permissive" ;;
  esac
elif [ -r /sys/fs/selinux/enforce ]; then
  se=$(tr -d "[:space:]" < /sys/fs/selinux/enforce 2>/dev/null)
  [ "$se" = "1" ] && mac_state="selinux:enforcing"
  [ "$se" = "0" ] && mac_state="selinux:permissive"
fi
if [ "$mac_state" = "none" ] && [ -r /sys/module/apparmor/parameters/enabled ]; then
  aa=$(tr -d "[:space:]" < /sys/module/apparmor/parameters/enabled 2>/dev/null)
  [ "$aa" = "Y" ] && mac_state="apparmor:enabled"
fi
printf "SUAR_SEC_MAC=%s\n" "$mac_state"

# 10. Patch & Kernel Reboot Exposure (read-only, zero outbound network)
running_k=$(uname -r 2>/dev/null || true)
latest_k=""
if command -v dpkg-query >/dev/null 2>&1; then
  latest_k=$(dpkg-query -W -f='\''${Status}\t${Package}\n'\'' "linux-image-*" 2>/dev/null | awk '\''$0 ~ /^install ok installed/ {p=$NF; sub(/^linux-image-/, "", p); if (p ~ /^[0-9]/) print p}'\'' | sort -V | tail -n 1)
elif command -v rpm >/dev/null 2>&1; then
  latest_k=$(rpm -q --qf "%{VERSION}-%{RELEASE}.%{ARCH}\n" kernel kernel-core 2>/dev/null | grep -v "is not installed" | sort -V | tail -n 1)
fi
if [ -z "$latest_k" ] && [ -d /boot ]; then
  latest_k=$(ls -1 /boot/vmlinuz-* 2>/dev/null | sed "s#^/boot/vmlinuz-##" | sort -V | tail -n 1)
fi

reboot_req="no"
if [ -f /var/run/reboot-required ] || [ -f /run/reboot-required ]; then
  reboot_req="yes"
elif command -v needs-restarting >/dev/null 2>&1; then
  needs-restarting -r >/dev/null 2>&1 || reboot_req="yes"
fi
if [ "$reboot_req" = "no" ] && [ -n "$running_k" ] && [ -n "$latest_k" ] && [ "$running_k" != "$latest_k" ]; then
  reboot_req="yes"
fi

pkg_mgr="unknown"
sec_upd="unknown"
tot_upd="unknown"
if command -v apt-get >/dev/null 2>&1; then
  pkg_mgr="apt"
  if [ -x /usr/lib/update-notifier/apt-check ]; then
    ac=$(/usr/lib/update-notifier/apt-check 2>&1 || true)
    case "$ac" in
      *";"*)
        tot_upd=${ac%%;*}
        sec_upd=${ac#*;}
        ;;
    esac
  else
    sim=$(apt-get -s -o Debug::NoLocking=true upgrade 2>/dev/null || true)
    if [ -n "$sim" ]; then
      tot_upd=$(printf "%s\n" "$sim" | awk '\''/^Inst /{c++} END{print c+0}'\'')
      sec_upd=$(printf "%s\n" "$sim" | awk '\''/^Inst / && tolower($0) ~ /security/{c++} END{print c+0}'\'')
    fi
  fi
elif command -v dnf >/dev/null 2>&1; then
  pkg_mgr="dnf"
  dnf_sec=$(dnf -C -q check-update --security 2>/dev/null || true)
  if [ -n "$dnf_sec" ]; then
    sec_upd=$(printf "%s\n" "$dnf_sec" | awk '\''NF >= 3 && $1 !~ /^(Last|Obsoleting|Security)/ {c++} END{print c+0}'\'')
  fi
elif command -v yum >/dev/null 2>&1; then
  pkg_mgr="yum"
elif command -v apk >/dev/null 2>&1; then
  pkg_mgr="apk"
  apk_out=$(apk list --upgradable 2>/dev/null || true)
  if [ -n "$apk_out" ]; then
    tot_upd=$(printf "%s\n" "$apk_out" | awk '\''NF > 0 {c++} END{print c+0}'\'')
  fi
fi

auto_upd="unknown"
if [ -r /etc/apt/apt.conf.d/20auto-upgrades ]; then
  if grep -Eq "Unattended-Upgrade[[:space:]]+\"1\"" /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null; then
    auto_upd="enabled:unattended-upgrades"
  else
    auto_upd="disabled"
  fi
elif command -v systemctl >/dev/null 2>&1 && systemctl is-enabled dnf-automatic.timer >/dev/null 2>&1; then
  auto_upd="enabled:dnf-automatic"
elif command -v systemctl >/dev/null 2>&1 && systemctl is-enabled unattended-upgrades >/dev/null 2>&1; then
  auto_upd="enabled:unattended-upgrades"
fi

bf_guard="none"
if (command -v systemctl >/dev/null 2>&1 && systemctl is-active fail2ban >/dev/null 2>&1) || [ -S /var/run/fail2ban/fail2ban.sock ] || [ -S /run/fail2ban/fail2ban.sock ]; then
  bf_guard="fail2ban"
elif (command -v systemctl >/dev/null 2>&1 && systemctl is-active crowdsec >/dev/null 2>&1) || command -v cscli >/dev/null 2>&1; then
  bf_guard="crowdsec"
fi

printf "SUAR_SEC_RUNNING_KERNEL=%s\n" "$running_k"
printf "SUAR_SEC_LATEST_KERNEL=%s\n" "$latest_k"
printf "SUAR_SEC_REBOOT_REQUIRED=%s\n" "$reboot_req"
printf "SUAR_SEC_PKG_MANAGER=%s\n" "$pkg_mgr"
printf "SUAR_SEC_SECURITY_UPDATES=%s\n" "$sec_upd"
printf "SUAR_SEC_TOTAL_UPDATES=%s\n" "$tot_upd"
printf "SUAR_SEC_AUTO_UPDATES=%s\n" "$auto_upd"
printf "SUAR_SEC_BRUTEFORCE_GUARD=%s\n" "$bf_guard"

# 11. Portable SHA-256 helper (read-only, zero temp files)
hash_stdin() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum 2>/dev/null | awk '\''{print $1}'\''
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 2>/dev/null | awk '\''{print $NF}'\''
  elif command -v busybox >/dev/null 2>&1; then
    busybox sha256sum 2>/dev/null | awk '\''{print $1}'\''
  else
    printf "unknown"
  fi
}

# 12. Canonical config hashes & active login-shell users (ZERO raw secret printing)
sshd_hash="restricted"
if [ -r /etc/ssh/sshd_config ]; then
  sshd_list="/etc/ssh/sshd_config"
  if [ -d /etc/ssh/sshd_config.d ]; then
    for sf in $(ls -1 /etc/ssh/sshd_config.d/*.conf 2>/dev/null | LC_ALL=C sort); do
      [ -r "$sf" ] && sshd_list="$sshd_list $sf"
    done
  fi
  sshd_hash=$(awk '\''/^[[:space:]]*#/ || /^[[:space:]]*$/ {next} {print}'\'' $sshd_list 2>/dev/null | hash_stdin)
fi
printf "SUAR_SEC_SSHD_CONFIG_HASH=%s\n" "${sshd_hash:-restricted}"

sudo_hash="restricted"
sudo_files=""
[ -r /etc/sudoers ] && sudo_files="/etc/sudoers"
if [ -d /etc/sudoers.d ] && [ -r /etc/sudoers.d ]; then
  for sd in $(ls -1 /etc/sudoers.d/* 2>/dev/null | LC_ALL=C sort); do
    [ -f "$sd" ] && [ -r "$sd" ] && sudo_files="$sudo_files $sd"
  done
fi
if [ -n "$sudo_files" ]; then
  sudo_hash=$(awk '\''/^[[:space:]]*#/ || /^[[:space:]]*$/ {next} {print}'\'' $sudo_files 2>/dev/null | hash_stdin)
fi
printf "SUAR_SEC_SUDOERS_HASH=%s\n" "${sudo_hash:-restricted}"

login_users=""
if [ -r /etc/passwd ]; then
  login_users=$(awk -F: '\''$1 != "" && substr($1,1,1) != "#" && $7 != "" && $7 !~ /(nologin|false|sync)$/ {print $1}'\'' /etc/passwd 2>/dev/null | LC_ALL=C sort -u | head -n 100 | paste -sd, - 2>/dev/null || true)
fi
printf "SUAR_SEC_LOGIN_USERS=%s\n" "$login_users"

# 13. SSH authorized_keys public-key inventory ONLY (NEVER read private keys)
ak_count=0
ak_trunc="no"
ak_rest="no"
printf "SUAR_SEC_AUTHKEYS_BEGIN\n"
emit_authkeys_file() {
  ak_u="$1"
  ak_p="$2"
  [ -f "$ak_p" ] || return 0
  if [ ! -r "$ak_p" ]; then
    ak_rest="yes"
    return 0
  fi
  while IFS= read -r ak_line || [ -n "$ak_line" ]; do
    case "$ak_line" in
      ""|\#*) continue ;;
    esac
    ak_trim=$(printf "%s" "$ak_line" | sed "s/^[[:space:]]*//")
    case "$ak_trim" in
      ""|\#*) continue ;;
    esac
    if [ "$ak_count" -ge 200 ]; then
      ak_trunc="yes"
      return 0
    fi
    printf "%s\t%s\t%s\n" "$ak_u" "$ak_p" "$ak_trim"
    ak_count=$((ak_count + 1))
  done < "$ak_p"
}

if [ -d /root/.ssh ] && [ ! -r /root/.ssh ]; then
  ak_rest="yes"
else
  emit_authkeys_file "root" "/root/.ssh/authorized_keys"
  emit_authkeys_file "root" "/root/.ssh/authorized_keys2"
fi

for ek in /etc/ssh/authorized_keys*; do
  [ -f "$ek" ] || continue
  emit_authkeys_file "system" "$ek"
done

if [ -r /etc/passwd ]; then
  awk -F: '\''$1 != "" && substr($1,1,1) != "#" && $1 != "root" && $6 != "" && $7 != "" && $7 !~ /(nologin|false|sync)$/ {print $1 "\t" $6}'\'' /etc/passwd 2>/dev/null | while IFS="$(printf "\t")" read -r lu lh; do
    [ -d "$lh/.ssh" ] || continue
    if [ ! -r "$lh/.ssh" ]; then
      printf "SUAR_SEC_AUTHKEYS_RESTRICTED_HINT=yes\n"
      continue
    fi
    for kf in "$lh/.ssh/authorized_keys" "$lh/.ssh/authorized_keys2"; do
      [ -f "$kf" ] || continue
      if [ ! -r "$kf" ]; then
        printf "SUAR_SEC_AUTHKEYS_RESTRICTED_HINT=yes\n"
        continue
      fi
      awk -v u="$lu" -v p="$kf" '\''/^[[:space:]]*#/ || /^[[:space:]]*$/ {next} {sub(/^[[:space:]]+/, ""); print u "\t" p "\t" $0}'\'' "$kf" 2>/dev/null
    done
  done | head -n 201 | while IFS= read -r sub_line; do
    if [ "$sub_line" = "SUAR_SEC_AUTHKEYS_RESTRICTED_HINT=yes" ]; then
      ak_rest="yes"
      continue
    fi
    if [ "$ak_count" -ge 200 ]; then
      ak_trunc="yes"
      break
    fi
    printf "%s\n" "$sub_line"
    ak_count=$((ak_count + 1))
  done
fi
printf "SUAR_SEC_AUTHKEYS_END\n"
printf "SUAR_SEC_AUTHKEYS_TRUNCATED=%s\n" "$ak_trunc"
printf "SUAR_SEC_AUTHKEYS_RESTRICTED=%s\n" "$ak_rest"

# 14. Persistence Watch (preload, cron, systemd, startup; max 150 items)
ps_count=0
ps_trunc="no"
ps_rest="no"
printf "SUAR_SEC_PERSIST_BEGIN\n"
file_owner() {
  if command -v stat >/dev/null 2>&1; then
    stat -c "%U" "$1" 2>/dev/null || ls -ld "$1" 2>/dev/null | awk '\''{print $3}'\''
  else
    ls -ld "$1" 2>/dev/null | awk '\''{print $3}'\''
  fi
}
emit_persist() {
  pk="$1"
  pp="$2"
  px="$3"
  [ -e "$pp" ] || return 0
  if [ -L "$pp" ]; then
    lt=$(readlink "$pp" 2>/dev/null || true)
    [ "$lt" = "/dev/null" ] && return 0
  fi
  [ -f "$pp" ] || return 0
  if [ ! -r "$pp" ]; then
    ps_rest="yes"
    return 0
  fi
  if [ "$ps_count" -ge 150 ]; then
    ps_trunc="yes"
    return 0
  fi
  po=$(file_owner "$pp")
  ph=$(hash_stdin < "$pp")
  printf "%s\t%s\t%s\t%s\t%s\n" "$pk" "$pp" "${po:-unknown}" "${ph:-unknown}" "$px"
  ps_count=$((ps_count + 1))
}

# preload: only emit /etc/ld.so.preload when non-empty/non-comment lines exist
if [ -f /etc/ld.so.preload ]; then
  if [ ! -r /etc/ld.so.preload ]; then
    ps_rest="yes"
  elif awk '\''/^[[:space:]]*#/ || /^[[:space:]]*$/ {next} {found=1; exit} END {exit !found}'\'' /etc/ld.so.preload 2>/dev/null; then
    emit_persist "preload" "/etc/ld.so.preload" "ld.so.preload"
  fi
fi

# cron
emit_persist "cron" "/etc/crontab" ""
for cdir in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
  [ -d "$cdir" ] || continue
  if [ ! -r "$cdir" ]; then
    ps_rest="yes"
    continue
  fi
  for cf in "$cdir"/*; do
    [ -f "$cf" ] || continue
    emit_persist "cron" "$cf" ""
  done
done
for sdir in /var/spool/cron/crontabs /var/spool/cron; do
  [ -d "$sdir" ] || continue
  if [ ! -r "$sdir" ]; then
    ps_rest="yes"
    continue
  fi
  for sf in "$sdir"/*; do
    [ -f "$sf" ] || continue
    emit_persist "cron" "$sf" ""
  done
done

# systemd (/etc/systemd/system only; skip /dev/null symlinks; ExecStart binary token ONLY)
if [ -d /etc/systemd/system ]; then
  for uf in /etc/systemd/system/*.service /etc/systemd/system/*.timer /etc/systemd/system/*.d/*.conf; do
    [ -e "$uf" ] || continue
    ex=""
    if [ -r "$uf" ]; then
      ex=$(awk -F= '\''/^[[:space:]]*ExecStart[[:space:]]*=/ {v=$2; sub(/^[[:space:]]+/, "", v); split(v, a, /[[:space:]]+/); b=a[1]; sub(/^[-@+!:]+/, "", b); if (b != "") {print b; exit}}'\'' "$uf" 2>/dev/null || true)
    fi
    emit_persist "systemd" "$uf" "$ex"
  done
fi

# startup
emit_persist "startup" "/etc/rc.local" ""
if [ -d /etc/profile.d ] && [ -r /etc/profile.d ]; then
  for pf in /etc/profile.d/*; do
    [ -f "$pf" ] || continue
    emit_persist "startup" "$pf" ""
  done
fi
printf "SUAR_SEC_PERSIST_END\n"
printf "SUAR_SEC_PERSIST_TRUNCATED=%s\n" "$ps_trunc"
printf "SUAR_SEC_PERSIST_RESTRICTED=%s\n" "$ps_rest"

printf "SUAR_SEC_END\n"
'
`
