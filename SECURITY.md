# Security

Use the latest release. Verify the distributed executable against the SHA-256 checksum in the same release. The binary is unsigned.

FileScope parses potentially untrusted bytes. It never runs input files. A successful scan or an empty indicator list is not a security verdict. Reports contain local paths and sampled strings. Review a report before sharing it.

Report a vulnerability privately to the repository owner through GitHub private vulnerability reporting when enabled. For a public issue, describe the affected version and impact and omit sensitive files, paths and credentials.
