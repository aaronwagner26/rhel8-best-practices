# Latest commands

## Extract only \`.ckl\` files from every \`.tar\` archive into one flat directory

Run in the directory containing the TAR archives. Replace \`/path/to/destination\` with your desired output directory.

\`\`\`bash
mkdir -p /path/to/destination

for f in ./*.tar; do
    [ -f "$f" ] || continue
    tar -xf "$f" -C /path/to/destination \
        --wildcards --no-anchored --transform='s|.*/||' '*.ckl'
done
\`\`\`

### Behavior

- Searches each \`.tar\` archive in the **current working directory**.
- Extracts files ending exactly in \`.ckl\`, not \`.cklb\`.
- \`--transform='s|.*/||'\` removes archived directory prefixes from extracted filenames, so files are placed **directly in the destination directory**, with **no archive subdirectories**.
- Keeps the TAR archives unchanged.
- **Name collision warning:** If multiple archives contain files with the same filename, later extractions can overwrite earlier copies.
- If an archive contains no matching \`.ckl\` files, GNU tar may report "Not found in archive" for that archive; it does not modify the archive.

### Optional: list matching archived paths without extracting

\`\`\`bash
for f in ./*.tar; do
    [ -f "$f" ] || continue
    printf '\\n%s\\n' "$f"
    tar -tf "$f" | grep -E '\\.ckl$' || true
done
\`\`\`

Uses standard GNU \`tar\` options available on RHEL 8.
