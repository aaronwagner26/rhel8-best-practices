# Latest commands

## 1. Extract .ckl files from .tar archives in the current directory

```bash
mkdir -p ./ckl_files
for archive in ./*.tar; do
  [[ -f "$archive" ]] || continue
  while IFS= read -r entry; do
    filename=${entry##*/}
    dest="./ckl_files/$filename"
    [[ ! -e "$dest" ]] || dest="./ckl_files/${archive##*/}--$filename"
    if [[ -e "$dest" ]]; then
      printf 'Skipping duplicate: %s\n' "$dest" >&2
      continue
    fi
    tar -xOf "$archive" -- "$entry" > "$dest" || {
      rm -f -- "$dest"
      printf 'Failed to extract %s from %s\n' "$entry" "$archive" >&2
    }
  done < <(tar -tf "$archive" | grep -Ei '(^|/)[^/]+\.ckl$')
done
```
