# Reporting a security issue

[Report a vulnerability privately on GitHub](https://github.com/itsmeyaw/pharos-dns/security/advisories/new).
Keep suspected vulnerabilities out of public issues, discussions, and pull requests
until the maintainers have coordinated disclosure with you.

Include the affected Pharos version or commit, how you deployed it, the impact
you observed, and the smallest example that reproduces it. For DNS behavior,
include the transport, a sanitized Corefile, and the query and response.
Mention whether you can reproduce it on the latest release.

Use synthetic names and addresses. Remove credentials, cookies, private keys,
TSIG secrets, kubeconfigs, and identifying client or zone data. If a credential
has already been disclosed, revoke or rotate it immediately. Deleting the file
or editing the report cannot invalidate a credential.
