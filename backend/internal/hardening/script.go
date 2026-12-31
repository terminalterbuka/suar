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

printf "SUAR_SEC_END\n"
'
`
