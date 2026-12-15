# Latest commands

## 1. Create hosts.txt on your Ansible control server

```ini
[rhel8]
192.168.1.10
192.168.1.11
192.168.1.12
```

## 2. Run a remote command as root on every host, saving output

```bash
ansible rhel8 -i hosts.txt -u YOUR_USERNAME -k -b -K \
  -m ansible.builtin.shell -a 'auditctl -s' -f 5 \
  2>&1 | tee "rhel8-output-$(date +%F-%H%M%S).log"
```
