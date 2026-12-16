# RHEL 8 DISA STIG — Command Library

Short, copyable remediations organized by vulnerability ID. Commands are intended for a **root shell** on RHEL 8, and each entry should be confirmed on a test system before being marked verified.

## Index

- [V-230264 — RHEL-08-010370: repository GPG checks](#v-230264--rhel-08-010370)
- [V-272484 — RHEL-08-010455: sudo SELinux administrator context](#v-272484--rhel-08-010455)

---

## V-272484 — RHEL-08-010455

**Severity:** CAT II

**Requirement:** Elevate the SELinux type and role when designated administrators use `sudo`.

**Status:** Pending validation on the target system.

### Remediation (run as root)

Creates `/etc/sudoers.d/admins` and configures the FreeIPA/Linux group **admins**. Preserves the user-requested `(root)` run-as restriction.

```bash
# V-272484 - Configure SELinux context elevation for sudo administrators
install -o root -g root -m 0440 /dev/null /etc/sudoers.d/admins

cat > /etc/sudoers.d/admins <<'EOF'
# FreeIPA group designated to administer this VM.
%admins ALL=(root) TYPE=sysadm_t ROLE=sysadm_r ALL

# Uncomment only if vmadmin is also a designated local administrator.
# user ALL=(root) TYPE=sysadm_t ROLE=sysadm_r ALL
EOF

visudo -c
```

### Verification

```bash
grep -rn 'sysadm_r' /etc/sudoers /etc/sudoers.d
getent group admins
visudo -c
```

### Notes

- **Existing file warning:** This command **overwrites** `/etc/sudoers.d/admins` if it already exists. Review/backup an existing file before running; do not remove other required administrator grants inadvertently.
- The `%admins` group must be resolvable on the system. The SELinux login/user mapping must also permit the `sysadm_r` transition; a valid sudoers file alone does not guarantee that `sudo` succeeds.
- DISA's published example uses `(ALL)`; the entry above deliberately uses `(root)` to match the requested configuration. Check for conflicting sudoers rules before treating this STIG as remediated.
- Verification has **not** been performed on a target VM; a successful `visudo -c` validates syntax, not the effective SELinux transition.

### References

- [RHEL-08-010455 / V-272484: STIG description and fix](https://stigaview.com/products/rhel8/v2r9/RHEL-08-010455/)
- [Red Hat Enterprise Linux 8: Confining an administrator with sudo and sysadm_r](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/using_selinux/managing-confined-and-unconfined-users_using-selinux)

---

## V-230264 — RHEL-08-010370

**Severity:** CAT I

**Requirement:** Verify RPM package signatures for software installed from configured repositories.

**Status:** Pending validation on target RHEL 8 hosts.

### Remediation (run as root)

Only edits existing, active `gpgcheck=0` entries in top-level `*.repo` files. Handles spaces around `=` and preserves the rest of each line, including optional trailing comments.

```bash
# V-230264 - Enable GPG checks in *.repo files
find /etc/yum.repos.d -maxdepth 1 -type f -name '*.repo' \
  -exec sed -i -E 's/^([[:space:]]*gpgcheck[[:space:]]*=[[:space:]]*)0([[:space:]]*(#.*)?)$/\11\2/' {} +
```

### Verification

```bash
# Show configured GPG checks in repo files
grep -HnE '^[[:space:]]*gpgcheck[[:space:]]*=' /etc/yum.repos.d/*.repo

# Look for any remaining active gpgcheck=0 lines
grep -HnE '^[[:space:]]*gpgcheck[[:space:]]*=[[:space:]]*0([[:space:]]*(#.*)?)$' /etc/yum.repos.d/*.repo || true
```

### Notes

- This command **does not add** missing `gpgcheck` settings or enable commented-out settings. Those must be evaluated separately under the STIG check.
- This command does not change the global `/etc/dnf/dnf.conf` setting, which has its own potential implications for package signature verification.
- Ensure configured repositories provide the appropriate trusted GPG keys; merely setting `gpgcheck=1` does not install/import keys. RPM installs from repositories with missing keys may fail until trust is configured.
- A successful rerun does not create duplicate settings, but `sed -i` can still update the file timestamp even if no values needed changing. Repository management tools may regenerate files later.

### References

- [DISA RHEL 8 STIG V-230264 / RHEL-08-010370](https://stigui.com/stigs/RHEL_8_STIG/groups/V-230264)
- [OpenSCAP RHEL 8 STIG guidance](https://static.open-scap.org/ssg-guides/ssg-rhel8-guide-stig.html)
