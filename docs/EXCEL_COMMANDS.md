# Excel Commands — RHEL 8 STIG remediation

Copy/paste reference for RHEL 8 STIG fixes. Commands are intended for a system administrator with root access. **Run firewall migrations from a console or out-of-band management session**: even a correct firewall configuration can interrupt SSH.

## V-244544 — Enable the firewalld service

**One-line fix:**

```bash
sudo systemctl enable --now firewalld
```

**Verify:** `systemctl is-enabled firewalld && systemctl is-active firewalld`

Starting a previously stopped firewall can immediately affect network access. Review required management access before starting it remotely.

## V-230504 — Migrate the current zone rules into the actual `drop` zone

**Goal:** Copy existing **services** (such as `ntp` and `ldaps`), **ports** (for example `8834/tcp`, `8080/tcp`, `8000/udp`), **rich rules including IPv4/IPv6 family/source matches**, and other zone-level policy settings from the existing default/active zone into the zone **named `drop`**. Make `drop` the default, and move explicit interface and source bindings to it.

**Correction to the earlier command:** `--set-target=DROP` on `public` does *not* migrate rules to the zone named `drop`. It is one STIG-compliant approach, but it is not the requested migration. The current RHEL 8 STIG checks the **active zone target**; the zone name need not literally be `drop`.

### Preflight — inspect before changing anything

```bash
sudo firewall-cmd --get-default-zone; sudo firewall-cmd --get-active-zones; sudo firewall-cmd --list-all; sudo firewall-cmd --permanent --list-all
```

Compare the **runtime** and **permanent** rules. In particular, confirm that your actual SSH management port, application ports, services, and rich rules are present. The migration below saves runtime configuration to permanent; this also overwrites any **pending permanent-only changes** that were not applied at runtime. Reconcile those differences before proceeding.

### Full migration — one copyable block

This cannot be made into a safe, universal one-liner: zone files can contain rich rules, forwarding, source bindings, and NetworkManager interface assignments. The following Bash block preserves the zone policy from its XML file rather than trying to parse the human-readable `--list-all` output.

It deliberately stops **without modifying the default zone** if there are multiple active zones, the active zone is not the default zone, or an already customized `drop` zone exists. Such configurations need a host-specific plan; blindly combining them can broaden access or cause a lockout.

```bash
sudo bash <<'BASH'
set -euo pipefail
umask 077
firewall-cmd --state >/dev/null || { echo "firewalld is not running" >&2; exit 1; }
old=$(firewall-cmd --get-default-zone)
[[ "$old" != drop ]] || { echo "Already using drop as default"; exit 0; }
active=$(firewall-cmd --get-active-zones | awk '/^[^[:space:]]/ { print $1 }')
[[ "$active" == "$old" ]] || { echo "Multiple active zones or active != default; review manually" >&2; exit 1; }
dest=/etc/firewalld/zones/drop.xml
[[ ! -e "$dest" ]] || { echo "Custom drop.xml already exists; review before overwriting" >&2; exit 1; }
read -r -a ifaces <<< "$(firewall-cmd --zone="$old" --list-interfaces)"
read -r -a sources <<< "$(firewall-cmd --zone="$old" --list-sources)"
backup="/root/firewalld-before-drop-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$backup"
cp -a /etc/firewalld "$backup/"
if [[ -d /etc/NetworkManager/system-connections ]]; then
    cp -a /etc/NetworkManager/system-connections "$backup/"
fi
firewall-cmd --runtime-to-permanent
[[ ! -e "$dest" ]] || { echo "drop.xml appeared while saving runtime; review manually" >&2; exit 1; }
sourcefile=$(firewall-cmd --permanent --path-zone="$old")
[[ -f "$sourcefile" ]] || { echo "Source zone XML missing: $sourcefile" >&2; exit 1; }
python3 - "$sourcefile" "$dest" <<'PY'
import sys
import xml.etree.ElementTree as ET
src, dst = sys.argv[1:]
tree = ET.parse(src)
zone = tree.getroot()
if zone.tag != "zone":
    raise ValueError("Unexpected zone XML")
zone.set("target", "DROP")
for child in list(zone):
    if child.tag in ("interface", "source"):
        zone.remove(child)  # Move bindings explicitly, not as duplicate assignments
tree.write(dst, encoding="utf-8", xml_declaration=True)
PY
if command -v restorecon >/dev/null; then restorecon "$dest"; fi
firewall-cmd --check-config
firewall-cmd --reload  # Loads cloned drop policy; old zone is still active
firewall-cmd --set-default-zone=drop
for iface in "${ifaces[@]}"; do
    firewall-cmd --zone=drop --change-interface="$iface"
    firewall-cmd --permanent --zone=drop --change-interface="$iface"
done
for source in "${sources[@]}"; do
    firewall-cmd --zone=drop --change-source="$source"
    firewall-cmd --permanent --zone="$old" --remove-source="$source"
    firewall-cmd --permanent --zone=drop --add-source="$source"
done
firewall-cmd --reload
systemctl enable firewalld
printf "\nBackup: %s\n" "$backup"
firewall-cmd --get-active-zones
firewall-cmd --zone=drop --list-all
BASH
```

The XML copy retains **all zone-level elements**, including services, ports, protocols, forward ports, source ports, masquerade, ICMP blocks, and rich rules. Only top-level `<interface>` and `<source>` *bindings* are excluded from the cloned file to avoid duplicate bindings; the script reassigns them afterward. Source matches **inside rich rules are preserved**. It also makes a backup of the original firewalld configuration and available NetworkManager connection profiles under `/root/`.

### Verify the result

```bash
sudo firewall-cmd --get-default-zone && sudo firewall-cmd --get-active-zones && sudo firewall-cmd --zone=drop --list-all && sudo firewall-cmd --permanent --zone=drop --list-all
```

Confirm `drop` has `target: DROP` and contains your prior services, ports, and rich rules. Test SSH and the mission/application ports **from an authorized remote host**. Also check that all active interface zones have target `DROP`.

**Scope and limitations:**

- This only migrates the **single existing default/active firewalld zone**. It intentionally does not merge multiple active zones or a customized `drop` configuration.
- `--runtime-to-permanent` saves all runtime firewalld state and can discard unapplied permanent-only settings; inspect differences first. Timed/temporary rules require separate review.
- Zone XML does **not** encompass every possible firewall mechanism: firewalld policies, direct rules, manually maintained nftables/iptables rules, and settings in other zones may require separate review.
- When NetworkManager controls interfaces, its `connection.zone` setting must remain correct after the move. The script attempts to update interface bindings; inspect `nmcli -f GENERAL.CONNECTION,GENERAL.DEVICE device show` and relevant connection profiles afterward.
- If migration fails, stop and investigate before rerunning. Restore the `/root/firewalld-before-drop-*` backup and any affected NetworkManager zone settings via console when necessary. This is not a transaction with an automatic rollback.
- No OS reboot is required for ordinary firewalld rule changes; the final `--reload` makes the permanent policy active.

**Sources:** [RHEL 8 STIG V-230504](https://stigui.com/stigs/RHEL_8_STIG/groups/V-230504) · [Red Hat firewalld zones](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/using-and-configuring-firewalld_configuring-and-managing-networking) · [firewall-cmd reference](https://firewalld.org/documentation/man-pages/firewall-cmd.html) · [firewalld zone XML](https://firewalld.org/documentation/zone/configuration-of-zones) 
