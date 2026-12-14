# Latest commands

## 1. Show first two file paths stored in a TAR archive

```bash
tar -tf archive.tar | grep -v '/$' | head -n 2
```

## 2. Show first two CKL paths stored in the TAR archive

```bash
tar -tf archive.tar | grep -Ei '(^|/)[^/]+\.ckl$' | head -n 2
```
