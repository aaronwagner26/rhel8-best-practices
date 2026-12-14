# Latest commands

## 1. Extract a TAR archive in the background across SSH disconnects

```bash
nohup tar -xf /path/to/archive.tar -C /REPO > "$HOME/tar-extract.log" 2>&1 < /dev/null &
disown
```

## 2. More robust on RHEL 8 — run extraction as a systemd service

```bash
sudo systemd-run --unit=repo-tar-extract /usr/bin/tar -xf /path/to/archive.tar -C /REPO
```

## 3. Check the systemd extraction job after reconnecting

```bash
sudo systemctl status repo-tar-extract.service
sudo journalctl -u repo-tar-extract.service --no-pager
```
