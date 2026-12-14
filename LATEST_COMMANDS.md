# Latest commands

## 1. Splunk — identify the active license group

```spl
| rest /services/licenser/groups count=0
| table title is_active stack_ids
| sort - is_active
```

## 2. Splunk — identify the license stack or pool that issued warnings

```spl
| rest /services/licenser/messages count=0
| table create_time severity category stack_id pool_id description
| sort - create_time
```
