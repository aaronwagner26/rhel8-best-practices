# Latest commands

## 1. Splunk Web — show installed license status and stack assignment

```spl
| rest /services/licenser/licenses count=0
| eval GiB=round(quota/1073741824,2)
| table title status group_id stack_id GiB expiration_time
```

## 2. RHEL terminal — alternative license details check

```bash
sudo /opt/splunk/bin/splunk list licenses
```
