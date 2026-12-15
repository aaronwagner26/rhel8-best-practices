# Latest commands

## 1. Create a valid one-host inventory (replace example IP)

```bash
printf '[rhel8]\n192.168.1.10\n' > hosts.ini
```

## 2. Confirm Ansible sees the server

```bash
ansible-inventory -i ./hosts.ini --graph
```

## 3. Execute the command as root, showing and saving output

```bash
set -o pipefail; ansible rhel8 -i ./hosts.ini -u YOUR_USERNAME -k -b -K -m ansible.builtin.command -a 'auditctl -s' 2>&1 | tee "rhel8-output-$(date +%F-%H%M%S).log"
```
