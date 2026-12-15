# Latest commands

## 1. Identify a downloaded Security Center RPM without installing it

Replace `/path/to/package.rpm` with the actual path to the downloaded RPM. If the distribution download is an archive, use the RPM extracted from that archive.

```bash
rpm -qp --qf '%{NAME} %{VERSION}-%{RELEASE}.%{ARCH}\n' "/path/to/package.rpm"
```

This queries the RPM's package metadata. It does not install the package or change the installed Security Center version.

For the Security Center 6.4.5 intermediate upgrade on RHEL 8, the expected package identity is:

```text
SecurityCenter 6.4.5-el8.x86_64
```

Tenable lists the full installer as `SecurityCenter-6.4.5-el8.x86_64.rpm`. A patch intended for an existing 6.4.5 installation is not the full 6.4.5 installer.

**Next step:** Return the actual package identity or the full package title/filename from the download listing. A distribution catalog number alone has not been verified against the Tenable release.

Identifying the correct RPM does not resolve the earlier failed migration. Recover to a consistent installation before attempting the intermediate upgrade.

### References

- [Tenable Security Center downloads](https://www.tenable.com/downloads/security-center)
- [RPM query documentation](https://rpm.org/docs/latest/man/rpm.8)
- [RPM query format documentation](https://rpm.org/docs/latest/man/rpm-queryformat.7.html)
