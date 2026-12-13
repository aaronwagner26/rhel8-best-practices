#!/usr/bin/env bash
# RHEL 8.10 / Splunk: deploy a SECOND rsyslog instance for UDP 514 -> NetApp NFS.
# The system rsyslog service stays root:root and retains local journald/syslog.
# The receiver starts as root to bind UDP 514, then drops to splunk:splunk
# before writing files. Its own config and systemd unit are managed here.
#
# Usage:
#   sudo bash install-rsyslog-remote-nfs.sh --check
#   sudo bash install-rsyslog-remote-nfs.sh
#   sudo bash install-rsyslog-remote-nfs.sh --archive-conflicting-logs
#
# --check: perform prerequisites and syntax tests; do not install the service.
# --archive-conflicting-logs: preserve non-writable existing *.log files in a
#   dated hidden subdirectory on the SAME NFS mount, allowing the new receiver
#   to create replacements. No log contents are deleted. Use only after review.
#
# Does NOT change NetApp exports, SELinux policy, auditd, firewalld, logrotate,
# Splunk inputs.conf or /etc/rsyslog.conf. A previously approved SELinux rule
# must permit syslogd_t -> nfs_t writes on this host.
# UDP is not encrypted, authenticated or guaranteed-delivery; this script is
# an operational migration, NOT a complete DISA STIG logging solution.
set -Eeuo pipefail
IFS=$'\n\t'
umask 077

readonly LOG_DIR='/var/log/splunk/splunk_syslog/host'
readonly REMOTE_CONF='/etc/rsyslog-remote.conf'
readonly REMOTE_UNIT='/etc/systemd/system/rsyslog-remote.service'
readonly OLD_RECEIVER='/etc/rsyslog.d/splunk_syslog.conf'
readonly REMOTE_SERVICE='rsyslog-remote.service'
readonly MARKER='# Managed by install-rsyslog-remote-nfs.sh'
readonly STAMP="$(date -u +%Y%m%dT%H%M%SZ)-$$"
readonly BACKUP_DIR="/var/backups/rsyslog-remote/${STAMP}"
readonly TEMP_DIR="$(mktemp -d /tmp/rsyslog-remote.XXXXXXXX)"

CHECK_ONLY=0
ARCHIVE_CONFLICTING=0
CHANGES_STARTED=0
COMPLETED=0
PREVIOUS_REMOTE_ACTIVE=0
PREVIOUS_REMOTE_ENABLED=0
HAD_CONF=0
HAD_UNIT=0
HAD_OLD_RECEIVER=0
ARCHIVE_DIR=''
declare -a CONFLICTING_FILES=()

msg()  { printf '[INFO] %s\n' "$*"; }
warn() { printf '[WARN] %s\n' "$*" >&2; }
die()  {
    printf '[ERROR] %s\n' "$*" >&2
    if [[ "${CHANGES_STARTED:-0}" == 1 && "${COMPLETED:-0}" == 0 ]]; then
        rollback 1
    fi
    exit 1
}

usage() {
    sed -n '/^# Usage:/,/^# --check:/p' "$0" | sed -n 's/^# \{0,1\}//p'
}

cleanup_temp() { rm -rf -- "$TEMP_DIR"; }

restore_previous_file() {
    local destination="$1" backed_up="$2" previously_existed="$3"
    if [[ "$previously_existed" == 1 ]]; then
        cp -p -- "$backed_up" "$destination" || warn "Could not restore $destination"
        restorecon -F "$destination" >/dev/null 2>&1 || true
    else
        rm -f -- "$destination" || warn "Could not remove $destination"
    fi
}

rollback() {
    local rc="$1"
    trap - ERR INT TERM
    set +e
    if [[ "$CHANGES_STARTED" == 1 && "$COMPLETED" == 0 ]]; then
        warn "Deployment failed (exit $rc). Attempting rollback."
        systemctl stop "$REMOTE_SERVICE" >/dev/null 2>&1
        restore_previous_file "$REMOTE_CONF" "$BACKUP_DIR/rsyslog-remote.conf" "$HAD_CONF"
        restore_previous_file "$REMOTE_UNIT" "$BACKUP_DIR/rsyslog-remote.service" "$HAD_UNIT"
        if [[ "$HAD_OLD_RECEIVER" == 1 ]]; then
            cp -p -- "$BACKUP_DIR/splunk_syslog.conf" "$OLD_RECEIVER" || warn "Could not restore original receiver config"
            restorecon -F "$OLD_RECEIVER" >/dev/null 2>&1 || true
        fi
        if [[ -n "$ARCHIVE_DIR" ]] && runuser -u splunk -g splunk -- test -d "$ARCHIVE_DIR"; then
            warn "Previously non-writable log files were preserved at $ARCHIVE_DIR"
            warn "They are NOT deleted or overwritten during rollback. Review and restore if needed."
        fi
        systemctl daemon-reload
        systemctl restart rsyslog || warn "Main rsyslog restart failed; inspect journalctl -u rsyslog"
        if [[ "$PREVIOUS_REMOTE_ENABLED" == 1 ]]; then
            systemctl enable "$REMOTE_SERVICE" >/dev/null 2>&1
        else
            systemctl disable "$REMOTE_SERVICE" >/dev/null 2>&1
        fi
        if [[ "$PREVIOUS_REMOTE_ACTIVE" == 1 ]]; then
            systemctl start "$REMOTE_SERVICE" || warn "Previous receiver could not be restarted"
        fi
        warn "Saved original configurations: $BACKUP_DIR"
        journalctl -u "$REMOTE_SERVICE" -n 15 --no-pager >&2 || true
    fi
    cleanup_temp
    exit "$rc"
}
trap 'rollback $?' ERR
trap 'rollback 130' INT
trap 'rollback 143' TERM
trap cleanup_temp EXIT

for arg in "$@"; do
    case "$arg" in
        --check) CHECK_ONLY=1 ;;
        --archive-conflicting-logs) ARCHIVE_CONFLICTING=1 ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown option: $arg (use --help)" ;;
    esac
done

# runuser preserves the caller's cwd; when executed from /root (or another
# restricted directory), 'runuser ... find' can report "failed to restore
# initial working directory: Permission denied" even with valid NFS access.
# A public working directory fixes it without changing any file permissions.
cd /

[[ "$EUID" -eq 0 ]] || die 'Run as root (sudo).'
# shellcheck source=/dev/null
source /etc/os-release
[[ "${ID:-}" == 'rhel' && "${VERSION_ID%%.*}" == 8 ]] || die 'This installer targets Red Hat Enterprise Linux 8.x.'
if [[ "${VERSION_ID:-}" != '8.10' ]]; then
    warn "Tested target is RHEL 8.10; detected ${VERSION_ID:-unknown}."
fi

for exe in rsyslogd systemctl findmnt runuser ss logger stat id getent install grep cp mv; do
    command -v "$exe" >/dev/null 2>&1 || die "Missing required command: $exe"
done
getent passwd splunk >/dev/null || die "User 'splunk' does not exist."
getent group splunk >/dev/null || die "Group 'splunk' does not exist."
[[ -d "$LOG_DIR" ]] || die "Destination directory missing: $LOG_DIR. Create it through your approved NetApp ownership procedure."

# Require an NFS mount; don't accidentally redirect remote logs to root disk.
NFS_TYPE="$(findmnt -nT "$LOG_DIR" -o FSTYPE)"
[[ "$NFS_TYPE" == nfs || "$NFS_TYPE" == nfs4 ]] || die "$LOG_DIR is on '$NFS_TYPE', not NFS. Refusing to change storage behavior."

systemctl is-active --quiet rsyslog.service || die 'Main rsyslog.service is not active; restore local logging first.'
MAIN_PID="$(systemctl show -p MainPID --value rsyslog.service)"
[[ "$MAIN_PID" =~ ^[0-9]+$ && "$MAIN_PID" -gt 1 ]] || die 'Could not determine running main rsyslog PID.'
MAIN_UID="$(ps -o uid= -p "$MAIN_PID" | tr -d ' ')"
[[ "$MAIN_UID" == 0 ]] || die 'Main rsyslog does not run as root. Fix its global privilege-drop settings first.'

# Do not override an operator-owned configuration or service.
for target in "$REMOTE_CONF" "$REMOTE_UNIT"; do
    if [[ -e "$target" ]] && ! grep -Fq "$MARKER" "$target"; then
        die "Refusing to overwrite an unmanaged file: $target"
    fi
done

# Port 514 must be free or owned by the legacy/main listener being migrated,
# or by an already-managed rsyslog-remote service during a repeat run.
if systemctl is-active --quiet "$REMOTE_SERVICE"; then
    PREVIOUS_REMOTE_ACTIVE=1
fi
if systemctl is-enabled --quiet "$REMOTE_SERVICE" 2>/dev/null; then
    PREVIOUS_REMOTE_ENABLED=1
fi
REMOTE_PID="$(systemctl show -p MainPID --value "$REMOTE_SERVICE" 2>/dev/null || true)"
LISTENERS="$(ss -H -lunp '( sport = :514 )' 2>/dev/null || true)"
if [[ -n "$LISTENERS" ]]; then
    mapfile -t LISTENER_PIDS < <(grep -oE 'pid=[0-9]+' <<< "$LISTENERS" | cut -d= -f2 | sort -u)
    [[ "${#LISTENER_PIDS[@]}" -gt 0 ]] || die "UDP 514 is occupied by an unidentified process: $LISTENERS"
    for listener in "${LISTENER_PIDS[@]}"; do
        if [[ "$listener" == "$MAIN_PID" ]]; then
            [[ -f "$OLD_RECEIVER" ]] || die 'Main rsyslog owns UDP 514 but expected receiver file is absent; review other inputs first.'
        elif [[ "$PREVIOUS_REMOTE_ACTIVE" == 1 && "$listener" == "$REMOTE_PID" ]]; then
            : # Existing managed receiver; safe to restart later.
        else
            die "UDP 514 is owned by unexpected PID $listener. Refusing to disrupt it."
        fi
    done
fi

# Detect old logs as the NFS-writable splunk identity, not root (squashed).
# No deletion ever.
while IFS= read -r -d '' candidate; do
    if ! runuser -u splunk -g splunk -- test -w "$candidate"; then
        CONFLICTING_FILES+=("$candidate")
    fi
done < <(runuser -u splunk -g splunk -- find "$LOG_DIR" -maxdepth 1 -type f -name '*.log' -print0)
if [[ "${#CONFLICTING_FILES[@]}" -gt 0 && "$ARCHIVE_CONFLICTING" != 1 ]]; then
    warn "${#CONFLICTING_FILES[@]} existing *.log file(s) cannot be appended by splunk. Example: ${CONFLICTING_FILES[0]}"
    die 'Preserve/migrate their ownership on NetApp, or rerun with --archive-conflicting-logs to move them into a dated subdirectory without deleting content.'
fi

# Test exact UID/GID mapping as the intended writer. This test is not a
# substitute for SELinux, because sudo/runuser can use a different domain.
SPLUNK_UID="$(id -u splunk)"
SPLUNK_GID="$(getent group splunk | cut -d: -f3)"
PROBE="$LOG_DIR/.rsyslog-remote-preflight-${STAMP}"
if ! runuser -u splunk -g splunk -- /bin/sh -c 'umask 077; : > "$1"' _ "$PROBE"; then
    die "splunk cannot create a file on the NFS directory; check NetApp access/UID/GID mapping."
fi
PROBE_OWNER="$(stat -c '%u:%g' "$PROBE")"
runuser -u splunk -g splunk -- rm -f -- "$PROBE" || die "Failed to clean up preflight file: $PROBE"
[[ "$PROBE_OWNER" == "$SPLUNK_UID:$SPLUNK_GID" ]] || die "NFS maps splunk to '$PROBE_OWNER' instead of '$SPLUNK_UID:$SPLUNK_GID'; check identity mapping."

# Render two self-contained files. No global inputs or journal access here.
cat > "$TEMP_DIR/rsyslog-remote.conf" <<'RSYSLOG'
# Managed by install-rsyslog-remote-nfs.sh
# RHEL 8.10 separate UDP 514 -> Splunk NFS syslog files.
# No imjournal/imfile input or persistent disk queue: no state directory needed.

# Bind UDP 514 at startup, then use the NFS-writable service identity.
$PrivDropToGroup splunk
$PrivDropToUser splunk

module(load="imudp")

template(name="RemoteLogPath" type="list") {
    constant(value="/var/log/splunk/splunk_syslog/host/")
    property(name="hostname" securePath="replace")
    constant(value="-")
    property(name="fromhost-ip" securePath="replace")
    constant(value=".log")
}

ruleset(name="RemoteSyslog") {
    action(
        type="omfile"
        dynaFile="RemoteLogPath"
        template="RSYSLOG_TraditionalFileFormat"
        fileCreateMode="0600"
    )
    stop
}

input(type="imudp" port="514" ruleset="RemoteSyslog")
RSYSLOG

cat > "$TEMP_DIR/rsyslog-remote.service" <<'UNIT'
# Managed by install-rsyslog-remote-nfs.sh
[Unit]
Description=RHEL 8 dedicated UDP syslog receiver to NetApp for Splunk
Wants=network-online.target
After=network-online.target
RequiresMountsFor=/var/log/splunk/splunk_syslog/host

[Service]
Type=simple
# Runs initially as root to bind privileged UDP 514; rsyslog then drops privileges.
ExecStartPre=/usr/sbin/rsyslogd -N 1 -f /etc/rsyslog-remote.conf
ExecStart=/usr/sbin/rsyslogd -n -iNONE -f /etc/rsyslog-remote.conf
Restart=on-failure
RestartSec=3s
UMask=0077

[Install]
WantedBy=multi-user.target
UNIT

msg 'Checking isolated rsyslog configuration syntax.'
rsyslogd -N 1 -f "$TEMP_DIR/rsyslog-remote.conf"
if [[ "$CHECK_ONLY" == 1 ]]; then
    msg 'Preflight passed. --check made no persistent configuration or service changes.'
    if [[ "$ARCHIVE_CONFLICTING" == 1 && "${#CONFLICTING_FILES[@]}" -gt 0 ]]; then
        msg "Deployment would archive ${#CONFLICTING_FILES[@]} incompatible existing logs."
    fi
    exit 0
fi

mkdir -p -m 0700 "$BACKUP_DIR"
for entry in "$REMOTE_CONF" "$REMOTE_UNIT" "$OLD_RECEIVER"; do
    if [[ -f "$entry" ]]; then
        cp -p -- "$entry" "$BACKUP_DIR/$(basename "$entry")"
        case "$entry" in
            "$REMOTE_CONF") HAD_CONF=1 ;;
            "$REMOTE_UNIT") HAD_UNIT=1 ;;
            "$OLD_RECEIVER") HAD_OLD_RECEIVER=1 ;;
        esac
    fi
done

# Safe point: originals are backed up and a rollback trap will restore them.
CHANGES_STARTED=1
install -m 0644 -o root -g root "$TEMP_DIR/rsyslog-remote.conf" "$REMOTE_CONF"
install -m 0644 -o root -g root "$TEMP_DIR/rsyslog-remote.service" "$REMOTE_UNIT"
if command -v restorecon >/dev/null 2>&1; then
    restorecon -F "$REMOTE_CONF" "$REMOTE_UNIT" >/dev/null 2>&1 || warn 'restorecon reported a warning; inspect SELinux contexts.'
fi

# Cutover: detach the old UDP input, then activate the new independent service.
if [[ -f "$OLD_RECEIVER" ]]; then
    rm -f -- "$OLD_RECEIVER" # Protected original is in BACKUP_DIR, outside include glob.
fi
rsyslogd -N 1 -f /etc/rsyslog.conf
systemctl daemon-reload
systemctl restart rsyslog.service
# Stop any previous managed receiver before moving pre-migration log files.
if [[ "$PREVIOUS_REMOTE_ACTIVE" == 1 ]]; then
    systemctl stop "$REMOTE_SERVICE"
fi

# If necessary, preserve old files created via NFS root squashing *after*
# shutting down the old listener. Originals are moved, not rewritten/deleted.
if [[ "$ARCHIVE_CONFLICTING" == 1 && "${#CONFLICTING_FILES[@]}" -gt 0 ]]; then
    ARCHIVE_DIR="$LOG_DIR/.rsyslog-migration-${STAMP}"
    runuser -u splunk -g splunk -- mkdir -m 0700 -- "$ARCHIVE_DIR"
    for item in "${CONFLICTING_FILES[@]}"; do
        [[ -e "$item" ]] || continue
        runuser -u splunk -g splunk -- mv -n -- "$item" "$ARCHIVE_DIR/"
    done
    msg "Preserved ${#CONFLICTING_FILES[@]} old logs in $ARCHIVE_DIR. Review them for retention and ingestion."
fi

systemctl enable "$REMOTE_SERVICE" >/dev/null
systemctl restart "$REMOTE_SERVICE"
systemctl is-active --quiet rsyslog.service || die 'Main rsyslog is not active after cutover.'
systemctl is-active --quiet "$REMOTE_SERVICE" || die 'Dedicated receiver is not active.'

MAIN_PID="$(systemctl show -p MainPID --value rsyslog.service)"
REMOTE_PID="$(systemctl show -p MainPID --value "$REMOTE_SERVICE")"
[[ "$(ps -o uid= -p "$MAIN_PID" | tr -d ' ')" == 0 ]] || die 'Main rsyslog lost root privileges.'
[[ "$(ps -o uid= -p "$REMOTE_PID" | tr -d ' ')" == "$SPLUNK_UID" ]] || die 'Remote rsyslog did not drop to splunk UID.'
[[ "$(ps -o gid= -p "$REMOTE_PID" | tr -d ' ')" == "$SPLUNK_GID" ]] || die 'Remote rsyslog did not drop to splunk GID.'

LISTENERS="$(ss -H -lunp '( sport = :514 )' 2>/dev/null || true)"
[[ "$LISTENERS" == *"pid=$REMOTE_PID,"* ]] || die "UDP 514 is not held by the dedicated receiver PID $REMOTE_PID."

# Test actual end-to-end UDP -> dynamic NFS file creation. Do not assume
# that the received hostname or fromhost-ip produces one fixed filename.
# UDP delivery and log writes are asynchronous: inspect recently updated
# per-host log files for this unique message marker.
# IMPORTANT: NFS file scans, reads, and stats MUST run as splunk. NetApp
# root squashing can prevent root from reading splunk-owned 0600 files.
TEST_MARKER="RSYSLOG_REMOTE_DEPLOY_TEST_${STAMP}"
logger -d -n 127.0.0.1 -P 514 -t rsyslog-remote-test "$TEST_MARKER"
TEST_PASSED=0
TEST_FILE=''
for i in {1..10}; do
    while IFS= read -r -d '' item; do
        # Read only the end of each recently modified log. This is bounded
        # for large NFS logs, and the marker should be in the latest records.
        if runuser -u splunk -g splunk -- tail -c 262144 -- "$item" 2>/dev/null | grep -F -- "$TEST_MARKER" >/dev/null; then
            TEST_PASSED=1
            TEST_FILE="$item"
            break
        fi
    done < <(runuser -u splunk -g splunk -- find "$LOG_DIR" -maxdepth 1 -type f -name '*.log' -mmin -5 -print0)
    [[ "$TEST_PASSED" == 1 ]] && break
    sleep 1
done
if [[ "$TEST_PASSED" != 1 ]]; then
    warn 'UDP message not found in recently modified NFS *.log files. Capturing diagnostics before rollback.'
    {
        printf '\n--- Receiver status ---\n'
        systemctl status "$REMOTE_SERVICE" --no-pager -l || true
        printf '\n--- Receiver journal ---\n'
        journalctl -b -u "$REMOTE_SERVICE" -n 50 --no-pager || true
        printf '\n--- rsyslog processes and SELinux domains ---\n'
        ps -C rsyslogd -o pid,user,group,label,args || true
        printf '\n--- UDP 514 listener ---\n'
        ss -H -lunp '( sport = :514 )' || true
        printf '\n--- Recent SELinux AVCs ---\n'
        if command -v ausearch >/dev/null 2>&1; then
            ausearch -m AVC,USER_AVC -ts recent 2>&1 | tail -35 || true
        else
            printf 'ausearch unavailable\n'
        fi
        printf '\n--- Recent NFS log files ---\n'
        runuser -u splunk -g splunk -- find "$LOG_DIR" -maxdepth 1 -type f -name '*.log' -mmin -5 -printf '%u:%g %m %p\n' || true
    } 2>&1 | tee "$BACKUP_DIR/udp-test-diagnostics.txt" >&2 || true
    die "End-to-end UDP test failed. Diagnostics saved: $BACKUP_DIR/udp-test-diagnostics.txt (the installer will roll back)."
fi
[[ "$(runuser -u splunk -g splunk -- stat -c '%u:%g' "$TEST_FILE")" == "$SPLUNK_UID:$SPLUNK_GID" ]] || die "Test file has unexpected UID:GID: $TEST_FILE"
[[ "$(runuser -u splunk -g splunk -- stat -c '%a' "$TEST_FILE")" == 600 ]] || die "Test file mode is not 0600: $TEST_FILE"

COMPLETED=1
msg 'SUCCESS: main rsyslog remains root; UDP receiver runs splunk:splunk.'
msg 'SUCCESS: UDP 514 test message created/appended in the NFS directory.'
msg "Service: systemctl status $REMOTE_SERVICE"
msg "Backups: $BACKUP_DIR"
msg "NFS logs: $LOG_DIR"
warn 'Verify Splunk inputs.conf monitors these files exactly once; check log rotation and approved off-host retention.'
warn 'UDP 514 remains unauthenticated/unencrypted and is not, by itself, a STIG-compliant log-offload transport.'
