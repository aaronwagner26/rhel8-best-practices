# Excel Commands — RHEL 8 STIG fixes

Copyable commands for the STIG spreadsheet. Test on a console before changing remote firewall rules.

## V-244544 — Enable firewalld

```bash
sudo systemctl enable --now firewalld
```

Verify: `systemctl is-enabled firewalld && systemctl is-active firewalld`.

## V-230504 — Switch to the actual drop zone while keeping existing rules

**Preflight (read-only):**

```bash
sudo firewall-cmd --get-default-zone; sudo firewall-cmd --get-active-zones; sudo firewall-cmd --list-all; sudo firewall-cmd --permanent --list-all
```

**Simple one-line fix** for a RHEL 8 server with *one active zone*, the active zone is the default, the desired rules are **already permanent**, the `drop` zone is not already customized in `/etc/firewalld/zones/drop.xml`, and there are **no explicit interface or source zone bindings to migrate**:

```bash
sudo bash -c 'set -e; z=$(firewall-cmd --get-default-zone); [ "$z" != drop ] && [ ! -e /etc/firewalld/zones/drop.xml ] || exit 1; cp "$(firewall-cmd --permanent --path-zone="$z")" /etc/firewalld/zones/drop.xml; sed -i -E "s@<zone[^>]*>@<zone target=\"DROP\">@" /etc/firewalld/zones/drop.xml; firewall-cmd --check-config; firewall-cmd --reload; firewall-cmd --set-default-zone=drop'
```

**What it does:** Copies the current **permanent** zone XML (services, ports, rich rules including rule family/source matches, and other zone-level settings) into the actual `drop` zone, sets its target to `DROP`, checks the configuration, reloads it, and makes `drop` the default. It refuses to overwrite an existing custom `/etc/firewalld/zones/drop.xml`.

**Verify:**

```bash
sudo firewall-cmd --get-default-zone && sudo firewall-cmd --get-active-zones && sudo firewall-cmd --zone=drop --list-all
```

**Important limitations (review before running):**

- This is a **simple, single-zone case**, **not** a universal migration. If interfaces or source addresses are explicitly bound to the old zone, changing the default **will not automatically move them**. Use `firewall-cmd --get-active-zones` and review NetworkManager `connection.zone` settings; reassign them deliberately.
- The source must contain the rules you intend to keep **permanently**. Compare runtime and permanent `--list-all` outputs. If rules exist only at runtime, explicitly reconcile and save them *before copying*. `firewall-cmd --runtime-to-permanent` saves **all** active runtime rules and overwrites permanent configuration, including possible pending permanent-only changes.
- Cloning an XML with top-level `<interface>` or `<source>` bindings into `drop` can create **duplicate zone bindings**. Do not use the short command in that case; those need to be moved, not copied. Rich-rule `<source>` elements are different and are preserved.
- A firewalld zone XML does not include firewalld policy objects, direct rules, manually created nftables rules, or policies belonging to other zones. The one-liner does **not** migrate those.
- Review SSH/management access and any application ports from a console. A reload can discard unsaved runtime rules. This command does not take an automatic backup or roll back if activation fails.
- If you only need STIG compliance (rather than the actual zone name `drop`), the even simpler `firewall-cmd --permanent --zone="$(firewall-cmd --get-default-zone)" --set-target=DROP && firewall-cmd --reload` **preserves the existing zone and its rules**. The STIG checks the target of **active zones**, not their names; explicitly bound zones must also have target `DROP`.

**References:** [RHEL 8 STIG V-230504](https://stigui.com/stigs/RHEL_8_STIG/groups/V-230504) · [firewall-cmd manual](https://firewalld.org/documentation/man-pages/firewall-cmd.html) · [firewalld zone XML](https://firewalld.org/documentation/zone/options.html) · [RHEL 8 firewalld zones](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/using-and-configuring-firewalld_configuring-and-managing-networking)
