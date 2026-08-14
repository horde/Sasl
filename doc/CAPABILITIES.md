# Capability comparison: horde/Sasl vs. pear/Auth_SASL2

A point-in-time comparison against
[`pear/Auth_SASL2`](https://github.com/pear/Auth_SASL2), the closest existing
PHP SASL library, to track what it offered that this library did not (and vice
versa).

| Capability | Auth_SASL2 | horde/Sasl |
|---|---|---|
| PLAIN, LOGIN, CRAM-MD5, DIGEST-MD5, EXTERNAL | ✅ (client only) | ✅ client **and** server |
| SCRAM | ✅ but channel binding is a hardcoded `n,` GS2 flag — explicitly marked `// TODO: support channel binding` and never implemented | ✅ full SCRAM-\*-PLUS with real GS2 header + `ChannelBindingProvider` |
| SCRAM hash agility | generic — accepts any `hash_hmac`-supported algorithm name (md2, md5, sha1, sha224, sha256, sha384, sha512) | SHA-1, SHA-256, and SHA-512 variants (+ their -PLUS channel-binding forms) — the algorithms actually seen in real-world SCRAM deployments |
| SASLprep / username normalization | `// TODO: prepare through SASLprep` — never implemented, raw string only | ✅ implemented (`Prep` over `horde/stringprep`) |
| ANONYMOUS (RFC 4505) | ✅ (client only) | ✅ client **and** server |
| Server-side mechanisms | ❌ none — Auth_SASL2 only generates client responses | ✅ PLAIN/LOGIN/CRAM-MD5/DIGEST-MD5/SCRAM/ANONYMOUS server mirrors |
| OAUTHBEARER / XOAUTH2 | ❌ not present | ✅ client-side |

**On SHA-224/384/SHA3 coverage:** deliberately not matched. Neither
`SCRAM-SHA-224`/`SCRAM-SHA-384` nor any `SCRAM-SHA3-*` variant is an
IANA-registered SASL mechanism name. No mainstream IMAP/SMTP/LDAP server
advertises them. SHA-1/256/512 are the only SCRAM hash variants with real
server-side adoption and registered mechanism names (RFC 5802/7677/9266).

## RFC trail

### Protocols

https://datatracker.ietf.org/doc/html/rfc4511 LDAPv3
https://datatracker.ietf.org/doc/html/rfc5804 ManageSieve A Protocol for Remotely Managing Sieve Scripts
https://datatracker.ietf.org/doc/html/rfc4954 SMTP Service Extension for Authentication
https://datatracker.ietf.org/doc/html/rfc3501 INTERNET MESSAGE ACCESS PROTOCOL - VERSION 4rev1
https://www.rfc-editor.org/info/rfc4959/ RFC 4959: IMAP Extension for Simple Authentication and Security Layer (SASL) Initial Client Response
https://www.rfc-editor.org/info/rfc9051/ RFC 9051: Internet Message Access Protocol (IMAP) - Version 4rev2

### Historical development

https://datatracker.ietf.org/doc/html/rfc6331 Moving DIGEST-MD5 to Historic
https://datatracker.ietf.org/doc/html/rfc5056 On the Use of Channel Bindings to Secure Channels
https://datatracker.ietf.org/doc/html/rfc7677 SCRAM-SHA-256 and SCRAM-SHA-256-PLUS Simple Authentication and Security Layer (SASL) Mechanisms
https://datatracker.ietf.org/doc/html/rfc5802 Salted Challenge Response Authentication Mechanism (SCRAM) SASL and GSS-API Mechanisms