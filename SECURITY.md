# Security Policy

FTP Manager is a PHP web application (`ftp-manager.php`) that handles logins, user roles, file uploads and downloads on a self-hosted server. A flaw can expose every file on that server or let someone run code on it, so please report security problems privately.

## Supported versions

| Version | Supported |
| --- | --- |
| Current `ftp-manager.php` on `main` (v3.0) | Yes |
| v2.x and older, including the `v1.0.b` tag | No. Please re-test on `main` before reporting |
| Forks and modified copies | No |

## How to report

Email **pnwcomputers@pm.me** with the subject `Security: ftp-manager - <short summary>`.

Please do not open a public issue, discussion or pull request for a vulnerability until it has been fixed.

FTP Manager is maintained by one person at Pacific Northwest Computers. Reports are read and handled as quickly as possible, but there is no guaranteed response time.

### What to include

- The commit you tested
- PHP version, web server (Apache, nginx, etc.) and operating system
- The request or steps that show the problem, against your own test install
- What an attacker needs first (no account, a `User` account, an `Admin` account)
- The impact you were able to confirm

Please test only on an install you own. Do not test against anyone else's server, and do not send real usernames, password hashes or files from a live site.

## In scope

- Authentication or session bypass, including the lockout and session regeneration logic
- A `User` (read-only) account gaining `Admin` rights or write access
- Directory traversal or reading and writing files outside the configured root
- Uploads that can be executed by the server, or that bypass the upload checks
- Cross-site scripting, CSRF, open redirects, or header injection
- Weak password storage, or secrets in the code, logs or responses

## Out of scope

- Server misconfiguration outside this project (for example PHP, TLS or web server settings), unless the README tells you to set it that way
- The upload malware scanning being a basic signature check: it is documented as basic and is not a replacement for antivirus
- Missing rate limiting on the network level, denial of service by traffic volume, and reports from automated scanners with no working proof
- Ordinary bugs and feature ideas. Please use [Issues](https://github.com/Pnwcomputers/ftp-manager/issues) for those.

## Disclosure

Please give a reasonable chance to release a fix before sharing details publicly. Reporters are credited in the changelog unless they prefer not to be.
