# Latest commands

## 1. Show only lines beginning with a specified text or pattern

```bash
grep '^PATTERN' /path/to/file
```

## 2. Example — lines starting with "RHEL"

```bash
grep '^RHEL' /path/to/file
```

## 3. Allow leading whitespace before the pattern

```bash
grep -E '^[[:space:]]*PATTERN' /path/to/file
```
