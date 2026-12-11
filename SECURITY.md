# Security Policy

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub issues** — for
a distribution that runs privileged (root) components, a public report is a disclosed
0-day before there is a fix.

Report privately, in order of preference:

1. **GitHub Private Security Advisories** — open the repository's **Security** tab and
   choose **Report a vulnerability** (GitHub's private advisory flow). This is the
   preferred channel: it is private, supports coordinated/embargoed collaboration, and
   can issue a CVE.
2. **Email** — <kitsumiko@k3sm.io>. Use this if the advisory flow is unavailable to
   you, or if you would rather not open a GitHub account to make a report.
3. **Direct contact** — message the maintainer **[@kitsumiko](https://github.com/kitsumiko)** on GitHub.

k3sm runs **privileged components** (a root networking helper, process
sandboxing). Please treat **local privilege escalation** and **sandbox escape**
findings as high severity, and include the affected component and a reproduction.

## Supported versions

Security fixes go into the latest published release and `main`. Older releases are
not patched. Please report against the latest release or `main`.

## Disclosure process

We follow **coordinated disclosure**: we will acknowledge your report, work on a
fix under embargo, and (unless you prefer otherwise) credit you when the fix is
released.
