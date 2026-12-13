# RHEL 8 Best Practices

Practical administration notes, scripts, and configuration examples for Red Hat Enterprise Linux 8. This repository provides a central place to review changes and retrieve them from another administration computer.

The initial examples were drafted with ChatGPT and checked against the documentation linked below. They still require validation on the target systems. These examples are not an official Red Hat or DISA publication, and they do not constitute a complete STIG compliance profile.

## Contents

| Location | Purpose |
| --- | --- |
| [docs/](docs/README.md) | Administration guides and troubleshooting notes. |
| [scripts/](scripts/README.md) | Administration scripts and their usage instructions. |
| [configs/rsyslog/rsyslog.conf](configs/rsyslog/rsyslog.conf) | Local system logging and TLS syslog forwarding to a Splunk indexer. |
| [configs/logrotate/syslog](configs/logrotate/syslog) | Rotation of the standard RHEL system text logs. |

## Get a copy

```bash
git clone https://github.com/aaronwagner26/rhel8-best-practices.git
cd rhel8-best-practices
```

Use `git pull --ff-only` to update an unmodified checkout. Keep machine-specific working copies outside this repository so updates do not overwrite local settings.

## Use the rsyslog example

The sample belongs at `/etc/rsyslog.conf` after adapting it to the target VM. Back up the existing file and compare its application-specific settings before replacement.

1. Install the `rsyslog` and `rsyslog-gnutls` packages from the system's approved repositories.
2. Replace both occurrences of `splunk-indexer.example.mil` with the receiver's hostname. The permitted peer must match the receiver's certificate identity.
3. Set the port to the receiver's raw TCP/TLS syslog input; the example uses `6514`. Splunk needs a corresponding `[tcp-ssl:6514]` input and its TLS settings. A Splunk-forwarder-protocol input is a different input type.
4. Supply the CA bundle, client certificate, and private key referenced under `/etc/pki/rsyslog/`. Keep the private key root-owned with mode `0600` and appropriate SELinux labels.
5. Ensure `/var/lib/rsyslog` is writable by rsyslog. Review the `1g` disk queue allowance against available storage and expected outages.
6. Review `/etc/rsyslog.d/*.conf` for another forwarding action to the same destination or a `stop`/discard rule that would change collection.

After adapting and installing the configuration, validate it:

```bash
sudo rsyslogd -N 1
```

Only after validation succeeds and the receiver is ready:

```bash
sudo systemctl restart rsyslog
logger -p authpriv.notice -t rsyslog-check "RHEL8 forwarding test"
```

Verify that the test event reaches Splunk. Syntax validation alone does not test the TLS connection. Check `journalctl -u rsyslog` if delivery fails.

The sample forwards all syslog priorities that reach its forwarding action. It does not add an `imfile` reader for `/var/log/audit/audit.log`; preserve one verified audit collection path. Its disk-assisted queue buffers outages but does not guarantee exactly-once delivery or survival of every crash. File creation settings apply to new files, not existing file permissions.

## Use the logrotate example

The sample belongs at `/etc/logrotate.d/syslog`. Replace the existing block for its five listed logs and preserve any additional custom blocks. Keep `include /etc/logrotate.d` in `/etc/logrotate.conf`.

- The example rotates daily and retains up to **30 rotated copies**. This is an illustrative local retention policy, not a DoD-mandated retention period. Preserve a longer approved requirement and review inherited settings in `/etc/logrotate.conf`.
- Older files are compressed; the newest rotated file remains uncompressed until the following rotation.
- Newly created files use `0600 root root` permissions.
- The postrotation command signals rsyslog to reopen its files without `copytruncate`.

Validate the full configuration without rotating or deleting logs:

```bash
sudo logrotate --debug /etc/logrotate.conf
```

Resolve any syntax or duplicate-entry errors. Confirm that the system's scheduled logrotate job is enabled. No logrotate service restart is needed.

Keep application-specific rotation files under `/etc/logrotate.d/`. Check for an existing rule before adding another log, including `boot.log`. Audit logs remain under auditd's rotation controls in `/etc/audit/auditd.conf`; do not add a blanket `/var/log/*` rule.

## Repository conventions

Publish generic examples with placeholder hostnames and paths. Keep real credentials, private keys, certificates, and environment-specific overrides outside the repository. The `.gitignore` covers common local files; review staged changes before publishing. Each new guide or script should identify its purpose, prerequisites, usage, and validation steps.

## Primary references

- [Red Hat Enterprise Linux 8: Configuring basic system settings — logging](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html-single/configuring_basic_system_settings/index)
- [Red Hat Enterprise Linux 8: Auditing the system](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/security_hardening/auditing-the-system_security-hardening)
- [DISA Cyber Exchange: STIG downloads](https://www.cyber.mil/stigs/downloads/)
- [rsyslog: File output module](https://docs.rsyslog.com/doc/configuration/modules/omfile.html)
- [rsyslog: Forwarding output module](https://docs.rsyslog.com/doc/configuration/modules/omfwd.html)
- [logrotate: Upstream manual](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in)
- [Splunk: inputs.conf reference](https://help.splunk.com/en/data-management/splunk-enterprise-admin-manual/10.0/configuration-file-reference/10.0.11-configuration-file-reference/inputs.conf)

No license has been selected for this repository.
