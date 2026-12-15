# Latest commands

## 1. Test a single RHEL 8 server by IP and save the output

```bash
ansible all -i '192.168.1.10,' -u YOUR_USERNAME -k -b -K -m ansible.builtin.command -a 'auditctl -s' 2>&1 | tee "rhel8-output-$(date +%F-%H%M%S).log"
```
