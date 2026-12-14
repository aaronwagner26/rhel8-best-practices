# Latest commands

## 1. Splunk — confirmed daily license usage from rollover summaries

```spl
index=_internal source=*license_usage* type=RolloverSummary earliest=-8d@d latest=now
| eval day=strftime(_time-43200,"%Y-%m-%d")
| stats latest(b) AS bytes by day, slave, pool
| stats sum(bytes) AS bytes by day
| eval GiB=round(bytes/1073741824,3)
| table day GiB
| sort day
```

## 2. Splunk — license usage by day and sourcetype over the last seven days

```spl
index=_internal source=*license_usage.log type=Usage earliest=-7d@d latest=now
| eval day=strftime(_time,"%Y-%m-%d")
| stats sum(b) AS bytes by day, st
| eval MiB=round(bytes/1048576,2)
| rename st AS sourcetype
| table day sourcetype MiB
| sort 0 day - MiB
```

## 3. Splunk — current license pool usage and allocations (run on license manager)

```spl
| rest /services/licenser/pools count=0
| eval usedGiB=round(used_bytes/1073741824,3)
| eval quotaGiB=round(effective_quota/1073741824,3)
| table title usedGiB quotaGiB
| sort - usedGiB
```
