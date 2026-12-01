/**
 * Reference scripts: starting points an admin can pick in the New script form (Tasks → Scripts).
 * Picking one only fills the form — the admin reads it, may change it, and saves it as their own
 * script, which then runs like any other (root, level custom, SHA-256 checked on the device).
 * Nothing here reaches a device by itself, and the client and the protocol are unchanged.
 *
 * Every body is POSIX sh for macOS and Linux (scripts never run on Windows), sets a fixed PATH,
 * stops on errors, and says what it changed. web/ui/tests/reference-scripts.test.mjs parses each
 * body with sh -n and checks the size limit, the header and the idempotent marker.
 *
 * Bodies are String.raw templates: write no backticks and no dollar-brace in them.
 */

/** @typedef {{id:string, name:string, description:string, changes:boolean, body:string}} ReferenceScript */

/** @type {ReadonlyArray<ReferenceScript>} */
export const REFERENCE_SCRIPTS = Object.freeze([
  {
    id: 'power-save',
    name: 'Power save mode',
    description: 'Shorter sleep timers and the operating system\'s power-saving profile: on macOS display 5, disk 10 and sleep 15 minutes, Power Nap off, Low Power Mode on battery; on Linux the power-saver profile (power-profiles-daemon or tuned) or the powersave CPU governor. Undo with "Balanced power".',
    changes: true,
    body: String.raw`#!/bin/sh
# Power save mode: shorter sleep timers and the OS's power-saving profile.
# Undo with the "Balanced power" reference script.
# remotehound: idempotent
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin
export PATH

case "$(uname -s)" in
Darwin)
  pmset -a displaysleep 5 disksleep 10 sleep 15 powernap 0
  # Low Power Mode exists on macOS 12 and later; older Macs skip it.
  if pmset -b lowpowermode 1 2>/dev/null; then
    echo "Low Power Mode on battery: on"
  else
    echo "Low Power Mode: not available on this Mac (skipped)"
  fi
  echo "Energy settings now:"
  pmset -g custom
  ;;
Linux)
  if command -v powerprofilesctl >/dev/null 2>&1 && powerprofilesctl set power-saver 2>/dev/null; then
    echo "Power profile: $(powerprofilesctl get)"
  elif command -v tuned-adm >/dev/null 2>&1 && tuned-adm profile powersave; then
    tuned-adm active
  else
    n=0
    for g in /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_governor; do
      [ -w "$g" ] || continue
      if grep -qw powersave "$(dirname "$g")/scaling_available_governors" 2>/dev/null; then
        echo powersave >"$g"
        n=$((n + 1))
      fi
    done
    if [ "$n" -eq 0 ]; then
      echo "No power profile tool and no CPU governor to set on this machine." >&2
      exit 1
    fi
    echo "CPU governor set to powersave on $n CPUs (until the next restart)."
  fi
  ;;
*)
  echo "Not supported on $(uname -s)." >&2
  exit 1
  ;;
esac
`,
  },
  {
    id: 'balanced-power',
    name: 'Balanced power',
    description: 'Undoes "Power save mode": on macOS restores Apple\'s default energy settings (this also undoes changes made by the Power settings task) and turns Low Power Mode off; on Linux sets the balanced profile or the default CPU governor.',
    changes: true,
    body: String.raw`#!/bin/sh
# Balanced power: back to the operating system's default energy settings.
# On macOS this also undoes changes made by the Power settings task.
# remotehound: idempotent
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin
export PATH

case "$(uname -s)" in
Darwin)
  pmset restoredefaults
  pmset -a lowpowermode 0 2>/dev/null || true
  echo "Energy settings now:"
  pmset -g custom
  ;;
Linux)
  if command -v powerprofilesctl >/dev/null 2>&1 && powerprofilesctl set balanced 2>/dev/null; then
    echo "Power profile: $(powerprofilesctl get)"
  elif command -v tuned-adm >/dev/null 2>&1; then
    p=$(tuned-adm recommend 2>/dev/null || echo balanced)
    tuned-adm profile "$p"
    tuned-adm active
  else
    n=0
    for g in /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_governor; do
      [ -w "$g" ] || continue
      avail=$(cat "$(dirname "$g")/scaling_available_governors" 2>/dev/null || true)
      for want in schedutil ondemand performance; do
        case " $avail " in *" $want "*) echo "$want" >"$g"; n=$((n + 1)); break ;; esac
      done
    done
    echo "CPU governor reset on $n CPUs."
  fi
  ;;
*)
  echo "Not supported on $(uname -s)." >&2
  exit 1
  ;;
esac
`,
  },
  {
    id: 'battery-health',
    name: 'Battery health',
    description: 'Read-only: charge, cycle count, condition and maximum capacity of the battery (pmset and system_profiler on macOS; upower or /sys on Linux). Changes nothing.',
    changes: false,
    body: String.raw`#!/bin/sh
# Battery health report. Read-only.
# remotehound: idempotent
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

case "$(uname -s)" in
Darwin)
  pmset -g batt
  system_profiler SPPowerDataType 2>/dev/null | grep -E 'Cycle Count|Condition|Maximum Capacity|Full Charge Capacity|Charging|Connected' || echo "No battery found."
  ;;
Linux)
  found=0
  if command -v upower >/dev/null 2>&1; then
    for b in $(upower -e 2>/dev/null | grep -i battery); do
      found=1
      upower -i "$b" | grep -E 'native-path|state|percentage|capacity|energy-full|charge-cycles|technology'
    done
  fi
  if [ "$found" -eq 0 ]; then
    for b in /sys/class/power_supply/BAT*; do
      [ -d "$b" ] || continue
      found=1
      echo "$(basename "$b"): status $(cat "$b/status" 2>/dev/null || echo unknown), charge $(cat "$b/capacity" 2>/dev/null || echo ?)%, cycles $(cat "$b/cycle_count" 2>/dev/null || echo ?)"
    done
  fi
  [ "$found" -eq 1 ] || echo "No battery found."
  ;;
*)
  echo "Not supported on $(uname -s)." >&2
  exit 1
  ;;
esac
`,
  },
  {
    id: 'disk-space',
    name: 'Disk space report',
    description: 'Read-only: free space on each local disk and the largest folders under the home folders and /var. Changes nothing; can take a few minutes on large disks.',
    changes: false,
    body: String.raw`#!/bin/sh
# Disk space report. Read-only.
# remotehound: idempotent
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

echo "== Free space =="
case "$(uname -s)" in
Darwin) df -hl ;;
*) df -h -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null || df -h ;;
esac

case "$(uname -s)" in
Darwin) homes=/Users ;;
*) homes=/home ;;
esac
for top in "$homes" /var; do
  [ -d "$top" ] || continue
  echo
  echo "== Largest folders in $top =="
  du -xkd 1 "$top" 2>/dev/null | sort -rn | head -n 12 | awk '{ printf "%8.1f GB  %s\n", $1 / 1048576, $2 }'
done
`,
  },
  {
    id: 'flush-dns',
    name: 'Flush the DNS cache',
    description: 'Clears the DNS cache, for when a site moved or a name resolves to an old address: dscacheutil and mDNSResponder on macOS; systemd-resolved or nscd on Linux.',
    changes: true,
    body: String.raw`#!/bin/sh
# Flush the DNS cache.
# remotehound: idempotent
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

case "$(uname -s)" in
Darwin)
  dscacheutil -flushcache
  killall -HUP mDNSResponder
  echo "DNS cache flushed."
  ;;
Linux)
  if command -v resolvectl >/dev/null 2>&1 && resolvectl flush-caches 2>/dev/null; then
    echo "systemd-resolved cache flushed."
  elif command -v nscd >/dev/null 2>&1 && nscd -i hosts 2>/dev/null; then
    echo "nscd hosts cache flushed."
  else
    echo "No DNS cache service on this machine: nothing to flush."
  fi
  ;;
*)
  echo "Not supported on $(uname -s)." >&2
  exit 1
  ;;
esac
`,
  },
  {
    id: 'network-check',
    name: 'Network check',
    description: 'Read-only: addresses, default route, DNS servers, a ping and a name lookup, and an HTTPS request to example.com, for "the internet is slow or down" reports. Changes nothing.',
    changes: false,
    body: String.raw`#!/bin/sh
# Network check. Read-only.
# remotehound: idempotent
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

echo "== Addresses =="
if command -v ip >/dev/null 2>&1; then ip -brief address; else ifconfig | awk '/^[a-z]/ { i = $1 } /inet / { print i, $2 }'; fi

echo
echo "== Default route =="
if command -v ip >/dev/null 2>&1; then ip route show default; else route -n get default 2>/dev/null | grep -E 'gateway|interface'; fi

echo
echo "== DNS servers =="
if [ "$(uname -s)" = Darwin ]; then scutil --dns | grep nameserver | sort -u; else grep -E '^nameserver' /etc/resolv.conf; fi

echo
echo "== Ping 1.1.1.1 =="
ping -c 3 1.1.1.1 || echo "Ping failed."

echo
echo "== Name lookup example.com =="
if command -v host >/dev/null 2>&1; then host example.com; else nslookup example.com; fi || echo "Lookup failed."

echo
echo "== HTTPS =="
curl -sS -o /dev/null -m 15 -w 'https://example.com: HTTP %{http_code} in %{time_total}s\n' https://example.com || echo "HTTPS request failed."
exit 0
`,
  },
  {
    id: 'restart-check',
    name: 'Restart check',
    description: 'Read-only: how long the machine has been up and whether it is waiting for a restart (pending updates on macOS; /var/run/reboot-required or needs-restarting on Linux). Changes nothing.',
    changes: false,
    body: String.raw`#!/bin/sh
# Restart check. Read-only.
# remotehound: idempotent
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

if command -v uptime >/dev/null 2>&1; then
  echo "Up: $(uptime)"
elif [ -r /proc/uptime ]; then
  echo "Up: $(awk '{ printf "%d days %d hours", $1 / 86400, ($1 % 86400) / 3600 }' /proc/uptime)"
fi
case "$(uname -s)" in
Darwin)
  last reboot | head -n 3
  echo
  echo "Pending Apple updates (may take a minute):"
  softwareupdate --list 2>&1 | grep -E 'Label|Title|Action|No new software' || true
  ;;
Linux)
  if [ -f /var/run/reboot-required ]; then
    echo "A restart is required."
    cat /var/run/reboot-required.pkgs 2>/dev/null || true
  elif command -v needs-restarting >/dev/null 2>&1; then
    needs-restarting -r || true
  else
    echo "No restart is pending."
  fi
  ;;
esac
exit 0
`,
  },
  {
    id: 'macos-firewall',
    name: 'Turn on the macOS firewall',
    description: 'Turns on the macOS application firewall (incoming connections only; RemoteHound\'s tunnel is outgoing and keeps working). On Linux it only reports the firewall\'s state and changes nothing.',
    changes: true,
    body: String.raw`#!/bin/sh
# Turn on the macOS application firewall. On Linux: report only.
# remotehound: idempotent
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

case "$(uname -s)" in
Darwin)
  fw=/usr/libexec/ApplicationFirewall/socketfilterfw
  "$fw" --setglobalstate on
  "$fw" --getglobalstate
  ;;
Linux)
  echo "Linux: nothing changed. Firewall state:"
  if command -v ufw >/dev/null 2>&1; then ufw status
  elif command -v firewall-cmd >/dev/null 2>&1; then firewall-cmd --state || true
  else nft list ruleset 2>/dev/null | head -n 40 || echo "No firewall tool found."
  fi
  ;;
*)
  echo "Not supported on $(uname -s)." >&2
  exit 1
  ;;
esac
`,
  },
])

/** The reference script with this id, or null. */
export function referenceScript(id) {
  return REFERENCE_SCRIPTS.find(s => s.id === id) || null
}
