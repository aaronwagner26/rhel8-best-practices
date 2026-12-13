# RHEL 8.10: Dedicated rsyslog UDP receiver on NetApp NFS

This is an **optional two-instance deployment** for a Splunk Enterprise indexer where the ordinary RHEL `rsyslog.service` needs root privileges to access `/var/log/secure` and journald, while a NetApp NFS mount root-squashes files created by root.

**The installed receiver configuration is `/etc/rsyslog-remote.conf`. If you already corrected its path manually, the GitHub update does not change your running system.**

**Single installer:** [`scripts/install-rsyslog-remote-nfs.sh`](../scripts/install-rsyslog-remote-nfs.sh). It contains both the receiver configuration and the systemd unit; it doesn't require template files.

## What it sets up

- Existing `rsyslog.service` remains `root:root` for local system logging.
- New `rsyslog-remote.service` starts as root to bind `514/udp`, then drops to `splunk:splunk` for NFS file writes.
- Receiver configuration: `/etc/rsyslog-remote.conf` (no journal input).
- Systemd unit: `/etc/systemd/system/rsyslog-remote.service`.
- Existing legacy receiver `/etc/rsyslog.d/splunk_syslog.conf` is backed up and removed from the main instance's include directory to avoid a second listener.
- Incoming log files: `/var/log/splunk/splunk_syslog/host/<sanitized-hostname>-<source-IP>.log` using mode `0600`, created as `splunk:splunk`.
- Checks RHEL, service identities, port ownership, NFS mount, UID mapping, file ownership, rsyslog syntax and actual UDP-to-NFS event delivery.
- On activation failure, attempts to restore original configurations and restart the main service. Before deployment, it also backs up configuration files to `/var/backups/rsyslog-remote/<timestamp>/`.

## Prerequisites

- RHEL 8.x (intended for RHEL 8.10), `rsyslog`, `splunk` user/group, sudo/root and an existing NFS-mounted `/var/log/splunk/splunk_syslog/host` directory.
- NetApp allows the `splunk` UID/GID to create files there. **Do not disable root squashing.**
- The existing main rsyslog service must already run as `root` and be healthy. Remove prior global `$PrivDropToUser splunk` and `$PrivDropToGroup splunk` from the main configuration.
- SELinux must permit the receiver's `syslogd_t` process to create files under the NFS `nfs_t` context. The installer intentionally **does not install or broaden SELinux policy**. Review previously approved local policy if an AVC denial occurs.
- UDP port 514 is either free, or currently owned by the original main rsyslog listener configured in `/etc/rsyslog.d/splunk_syslog.conf`.
- Review existing `*.log` files owned by `nobody` or otherwise non-writable by `splunk` before deployment. The default run will refuse to overwrite or move them.

## Deployment

```bash
# Optional: review checks without a permanent configuration change.
sudo bash scripts/install-rsyslog-remote-nfs.sh --check

# Normal deployment when existing log files are already writable by splunk:
sudo bash scripts/install-rsyslog-remote-nfs.sh

# If existing root-squashed *.log files would block new writes, preserve them
# in a dated hidden directory within the same NFS mount during cutover:
sudo bash scripts/install-rsyslog-remote-nfs.sh --archive-conflicting-logs
```

The archival option **moves** incompatible existing `*.log` files; it never deletes their contents. They may still require a NetApp-side owner repair for future access or ingestion. Because this changes file paths, follow your organization's log-retention/change-control procedure before using it.

The script restarts the main `rsyslog.service` and enables/starts `rsyslog-remote.service`. There is a brief UDP receiver interruption during cutover. UDP doesn't guarantee delivery during this period.

## Check the result

```bash
systemctl status rsyslog rsyslog-remote --no-pager
ps -C rsyslogd -o user,group,label,args
sudo ss -lunp | grep ':514'
sudo ls -l /var/log/splunk/splunk_syslog/host
sudo journalctl -u rsyslog-remote -n 50 --no-pager
```

The installer sends a test message over `127.0.0.1:514/udp` and verifies that the resulting file is `splunk:splunk` with mode `0600`. It **does not** configure Splunk file monitoring, firewall rules, log rotation or auditd, and does not guarantee external senders can cross a network firewall. Configure Splunk's `monitor://` input for this directory exactly once.

If the new service fails, review `journalctl -u rsyslog-remote`, `ausearch -m AVC,USER_AVC -ts recent`, and the backup directory printed by the script. Avoid weakening SELinux or NFS permissions as a workaround.

## Security and compliance

This setup addresses privilege separation and NetApp root squashing. **UDP 514 remains unencrypted, unauthenticated, and unreliable**. This is not a complete DoD STIG-compliant log-offloading architecture. For production use, plan a supported encrypted/authenticated and reliable collector transport with the approving security team.

References: [rsyslog privilege dropping](https://docs.rsyslog.com/doc/configuration/droppriv.html), [rsyslogd multiple-instance PID option](https://man7.org/linux/man-pages/man8/rsyslogd.8.html), [rsyslog dynamic file output](https://docs.rsyslog.com/doc/reference/parameters/omfile-dynafile.html), [Red Hat RHEL 8 remote logging](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html-single/configuring_basic_system_settings/index).