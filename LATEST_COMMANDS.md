# Latest commands

## 1. Show only lines that begin with a literal opening square bracket `[`

```bash
grep '^\[' /path/to/file
```

## 2. Allow indentation before the opening square bracket

```bash
grep -E '^[[:space:]]*\[' /path/to/file
```
