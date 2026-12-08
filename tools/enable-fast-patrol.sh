#!/bin/bash
# Adjust the two existing patrol units after installing the SOC code.
set -euo pipefail
umask 077

[[ $EUID -eq 0 ]] || { echo 'Запустите из административного терминала Wazuh.' >&2; exit 1; }
service=wazuh-ai-patrol.service
timer=wazuh-ai-patrol.timer
py=/opt/wazuh-mcp/venv/bin/python
app=/opt/wazuh-ai
test -r "$app/fast_response.py"
test -r /etc/wazuh-ai/prompts/fast-response.txt
grep -Fq '"scheduled-patrol"' "$app/soc.py"
systemctl show -p ExecStart --value "$service" |
  grep -F "$py" | grep -F "$app/soc.py" >/dev/null
test "$(systemctl show -p LoadState --value "$timer")" = loaded

exec 8>/run/lock/wazuh-ai-fast-patrol-install.lock
flock -n 8
work=$(mktemp -d /root/wazuh-ai-fast-schedule.XXXXXX)
cat >"$work/service.conf" <<UNIT
[Service]
ExecStart=
ExecStart=$py $app/soc.py scheduled-patrol
UNIT
cat >"$work/timer.conf" <<'UNIT'
[Timer]
OnCalendar=
OnCalendar=*-*-* *:00/5:00
UNIT

expected_calendar=$(LC_ALL=C systemd-analyze calendar '*-*-* *:00/5:00' |
  sed -n 's/^[[:space:]]*Normalized form: //p')
test -n "$expected_calendar"
service_dropin=/etc/systemd/system/$service.d/zz-wazuh-ai-fast-patrol.conf
timer_dropin=/etc/systemd/system/$timer.d/zz-wazuh-ai-fast-patrol.conf
for target in "$service_dropin" "$timer_dropin"; do
  if [[ -e "$target" || -L "$target" ]]; then
    expected="$work/service.conf"
    [[ "$target" != "$timer_dropin" ]] || expected="$work/timer.conf"
    if [[ -L "$target" ]] || ! cmp -s "$target" "$expected"; then
      echo "Уже существует отличающаяся настройка: $target" >&2
      exit 1
    fi
  fi
done

active=0
if systemctl is-active --quiet "$timer"; then
  active=1
fi
created=()
rollback() {
  local status=$?
  if (( status != 0 && ${#created[@]} > 0 )); then
    rm -f -- "${created[@]}"
    systemctl daemon-reload || true
    if (( active )); then
      systemctl restart "$timer" || true
    fi
    echo 'Локальные настройки быстрого запуска отменены.' >&2
  fi
}
trap rollback EXIT

if [[ ! -e "$service_dropin" ]]; then
  install -d -m 0755 "${service_dropin%/*}"
  created+=("$service_dropin")
  install -m 0644 "$work/service.conf" "$service_dropin"
fi
if [[ ! -e "$timer_dropin" ]]; then
  install -d -m 0755 "${timer_dropin%/*}"
  created+=("$timer_dropin")
  install -m 0644 "$work/timer.conf" "$timer_dropin"
fi
systemctl daemon-reload
systemctl show -p ExecStart --value "$service" | grep -F "$app/soc.py scheduled-patrol" >/dev/null
calendar=$(systemctl show -p TimersCalendar --value "$timer")
if [[ "$calendar" != *"OnCalendar=$expected_calendar ;"* ]]; then
  echo "Другая локальная настройка перекрывает расписание: $calendar" >&2
  exit 1
fi
if (( active )); then
  systemctl restart "$timer"
fi
trap - EXIT
systemctl list-timers --all "$timer" --no-pager
echo 'Настроен быстрый проход каждые 5 минут. Полный патруль каждые 30 минут.'
