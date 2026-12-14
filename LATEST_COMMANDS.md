# Latest commands

## 1. Splunk — license usage by sourcetype

```spl
index=_internal source=*license_usage.log type=Usage earliest=@d
| stats sum(b) AS bytes by st
| eval MiB=round(bytes/1024/1024,2)
| rename st AS sourcetype
| sort 0 - MiB
| table sourcetype MiB
```

## 2. Splunk — license usage by host and source

```spl
index=_internal source=*license_usage.log type=Usage earliest=@d
| stats sum(b) AS bytes by h, s
| eval MiB=round(bytes/1024/1024,2)
| rename h AS host, s AS source
| sort 0 - MiB
| head 20
| table host source MiB
```

## 3. RHEL 8 — check SSSD debug-level overrides

```bash
sudo grep -RniE '^[[:space:]]*debug_level' \
  /etc/sssd/sssd.conf /etc/sssd/conf.d/
```
