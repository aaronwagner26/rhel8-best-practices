# Latest commands

## 1. Inspect Security Center policy-related table definitions (read-only)

**Context:** Security Center 6.1.1 to 6.5.1 upgrade on RHEL 8.10 failed during `migration/6.3.0 PopulatePolicyTemplatePlugins` with `Policy Template #18 does not exist` (code `147`).

Run on the Security Center server:

```bash
sudo /opt/sc/support/bin/sqlite3 -readonly /opt/sc/application.db \
"SELECT name, sql
 FROM sqlite_master
 WHERE type='table' AND name LIKE '%policy%';"
```

The `-readonly` option opens the database in read-only mode. This query displays policy-related table names and definitions without changing records. It does not yet check whether template 18 exists.

**Next step:** Return the output so the next check can use the actual table and column names. Also confirm whether a snapshot or full backup exists from before the upgrade.
