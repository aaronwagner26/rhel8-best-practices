# Latest commands

## 1. Show the matching "findings" line and 10 lines after it

```bash
grep -n -A 10 '^findings' /path/to/file
```

## 2. Include two lines before each match as well

```bash
grep -n -B 2 -A 10 '^findings' /path/to/file
```
