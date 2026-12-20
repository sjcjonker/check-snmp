# Changelog

## v3.1.0

- Add SNMPv3 authPriv (SHA-1/AES-128 defaults) without protocol fallback.
- Suppress credential-bearing parser and session diagnostics.
- Validate load, memory, process, disk, file, arbitrary OID and legacy exec
  responses; honor numeric SNMP error flags and reject incomplete table scans.
- Use raw memory values for threshold calculations, including small swap areas.
- Reject invalid expected patterns and nonpositive timeout values.
- Preserve the original license, attribution and legacy CLI.
- Add offline regression tests and concise deployment guidance.
