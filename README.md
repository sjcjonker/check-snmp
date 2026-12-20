# check-snmp

Nagios-compatible Perl monitoring plugin for system metrics exposed by Net-SNMP.
Originally written by **Guenther (Günther) Stangl** in 2007 (v3.0.0, March
2008), independently maintained by Stijn Jonker with the author's permission.
The original GPL-3.0-or-later license and copyright are retained; see [LICENSE](LICENSE).
This is distinct from the compiled Monitoring Plugins `check_snmp`.

## Requirements

Perl, Net::SNMP and Nagios `utils.pm` on `/usr/lib/nagios/plugins/`.
On Debian/Ubuntu install `libnet-snmp-perl` and `monitoring-plugins-common`
(and the Net::SNMP authentication/privacy dependencies for SNMPv3).
Run as an unprivileged monitoring account.

## Usage

```sh
./check_snmp.pl -h
./check_snmp.pl -H 192.0.2.10 --snmpv3 --login demo-monitor --passwd demo-auth-123 --privpass demo-priv-456 -o load
./check_snmp.pl -2 -H 192.0.2.10 -C '<read-only-community>' -o disk
./check_snmp.pl -2 -H 192.0.2.10 -C '<read-only-community>' -o proc
./check_snmp.pl -2 -H 192.0.2.10 -C '<read-only-community>' -o mem -T linux -w 5.0,40.0 -c 2.5,25.0
```

Prefer SNMPv3 authPriv: SHA-1 (`sha`) and AES-128 (`aes`) defaults.
Both passphrases are required; community and v3 options cannot be combined and
there is no protocol fallback. Legacy SNMPv1 remains the default; `-2` uses
SNMPv2c. See the security guidance below.

Disk/process/file/load thresholds are configured in the agent.
Memory thresholds are percentages **free** (RAM, SWAP); Linux mode adds buffers
and cache. Other modes: `file`, `version`, `ALL`, `ALL_P`, legacy `exec_#`
(remote agent-configured checks), and numeric dotted OIDs.
The plugin does not execute local shell commands. The default global timeout
is up to 15 seconds; override with positive `-t` seconds.

Exit codes: 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN. Invalid or incomplete
SNMP responses do not report OK. For compatibility, aggregate `ALL`/`ALL_P`
returns 1 on component UNKNOWN; failed table scans and SNMPv3 transport errors
return 3. An explicit `-e` regex may override valid legacy exec status,
but cannot turn a missing or malformed response into OK.

## Development

```sh
perl -c check_snmp.pl
python3 -m unittest discover -s tests -v
```

Tests use offline Net::SNMP and Nagios stubs; no devices, network or real
credentials are necessary.

Thanks to Günther for the original plugin and for allowing its continued
maintenance. See [Net::SNMP](https://metacpan.org/pod/Net::SNMP) for the library
documentation.

## Security

### Deployment

- Use SNMPv3 authPriv (SHA-1/AES-128 with the supported Net::SNMP library)
  and read-only views on restricted management networks. SNMPv1/v2c lack
  confidentiality and authentication of responses.
- Community strings and SNMPv3 passphrases passed via command-line arguments may
  be visible to local users with process access. Protect monitoring
  configuration and avoid real credentials in shell history.
- Run the plugin as an unprivileged monitoring account. Treat SNMP agent
  responses, especially text/performance data, as untrusted downstream input.
  Only enable legacy exec checks intentionally on configured agents.

### Reporting vulnerabilities

Contact the current repository maintainer privately, preferably via GitHub
private vulnerability reporting if enabled. Include the affected version,
impact and a minimal reproduction without real credentials or private host
information. Do not post sensitive details in public issues.
