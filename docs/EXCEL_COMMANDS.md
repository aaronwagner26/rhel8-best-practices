# Excel Commands — RHEL 8 STIG remediation

A simple reference for pasting **one-line Bash commands** into the STIG tracking workbook or running them manually. Each command assumes RHEL 8 and administrative privileges via `sudo`. Review changes on a console before running remotely.

> **Important:** These commands assume firewalld is the firewall manager. They do **not** import existing iptables/nftables rules from a different firewall manager. Changing firewalld settings can disconnect SSH or applications; use console/out-of-band access on remote servers.

## V-244544 — A firewall must be active on RHEL 8

**Fix command:**

```bash
sudo systemctl enable --now firewalld
```

**Check:**

```bash
systemctl is-enabled firewalld && systemctl is-active firewalld
```

This enables firewalld on boot and starts it now. **If it is currently stopped**, starting it can immediately change firewall behavior, so review required access first.

## V-230504 — Deny all incoming traffic except explicitly allowed connections

**Before changing anything, inspect the default zone, active interface bindings, and runtime/permanent exceptions:**

```bash
sudo firewall-cmd --get-default-zone && sudo firewall-cmd --get-active-zones && sudo firewall-cmd --list-all && sudo firewall-cmd --permanent --list-all
```

**Recommended one-line fix for a host whose interfaces use the current default zone:**

```bash
sudo firewall-cmd --permanent --zone="$(sudo firewall-cmd --get-default-zone)" --set-target=DROP && sudo firewall-cmd --reload
```

This **changes the target of the existing zone to DROP**, keeping its configured services, ports, rich rules, and other zone options. The zone can still be named `public` or another name. This meets the rule's **DROP target** intent without a hazardous zone migration.

**Check after the change:**

```bash
sudo firewall-cmd --get-active-zones && sudo firewall-cmd --list-all
```

Check the target of **every active zone** (especially if NetworkManager explicitly assigns an interface to a zone). The STIG checks active zone targets; changing only the default zone does **not** remediate another active zone that still uses a non-DROP target.

**Cautions:**
- `firewall-cmd --reload` discards **runtime-only** rules not saved to permanent configuration. Compare `--list-all` with `--permanent --list-all` first; review and save intended differences before reloading.
- If an interface uses a separate active zone, apply `--set-target=DROP` to that zone too after reviewing its allowed traffic.
- If `firewalld` is not installed or another firewall manager is used, do not assume this command preserves the other manager's rules.
- A zone target of `DROP` generally controls **incoming** traffic to the host, not an automatic deny-all **outbound** policy. Review any additional outbound filtering policy your environment requires.

## Both STIGs — one command (common single-default-zone setup)

```bash
sudo systemctl enable --now firewalld && sudo firewall-cmd --permanent --zone="$(sudo firewall-cmd --get-default-zone)" --set-target=DROP && sudo firewall-cmd --reload
```

**Use this combined line only after the preflight checks above.** It does not copy or overwrite zone definitions; it preserves their existing permanent exceptions by changing the target in place.

### If the default zone name must literally become `drop`

This is **not required by V-230504**: the published check examines the `DROP` **target of active zones**, not a literal zone name. The command `firewall-cmd --set-default-zone=drop` alone does **not** copy the previous zone's exceptions, and it does not reassign NetworkManager interfaces explicitly bound to another zone. Applying it blindly can lock out SSH or break services.

For an actual move to the built-in `drop` zone, first inventory all configured services, ports, rich rules, forward ports, source-port rules, source/interface bindings, policies, and runtime-only changes. Move the required exceptions and interface/source assignments, validate connectivity and persistent configuration, **then** set the default zone to `drop`. There is no reliable short generic one-liner that safely migrates *arbitrary* existing firewall policies.

**References:**
- [V-244544](https://stigui.com/stigs/RHEL_8_STIG/groups/V-244544)
- [V-230504](https://stigui.com/stigs/RHEL_8_STIG/groups/V-230504)
- [RHEL 8 firewalld zones — Red Hat](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/securing_networks/using-and-configuring-firewalld_securing-networks)
- [firewalld runtime vs permanent configuration](https://firewalld.org/documentation/configuration/runtime-versus-permanent.html)
