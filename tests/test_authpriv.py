"""Exercise the real CLI with a mocked Net::SNMP transport."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

PLUGIN = Path(__file__).resolve().parents[1] / 'check_snmp.pl'
EXTEND = PLUGIN.name == 'check_snmp_extend_get.pl'
AUTH = ('--snmpv3', '--login', 'demo-user', '--passwd', 'demo-auth-123',
        '--privpass', 'demo-priv-456')
SYSNAME = '.1.3.6.1.2.1.1.5.0'
LOAD = '.1.3.6.1.4.1.2021.10.1.'
EXTEND_BASE = '1.3.6.1.4.1.8072.1.3.2.3.1.'
EXTEND_INDEX = '6.99.98.45.101.116.99'


class AuthPriv(unittest.TestCase):
    def run_check(self, options=AUTH, failure='', target=None):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'Net').mkdir()
            (root / 'utils.pm').write_text('''package utils;
use Exporter 'import';
our @EXPORT_OK = qw($TIMEOUT %ERRORS);
our $TIMEOUT = 2;
our %ERRORS = (OK=>0, WARNING=>1, CRITICAL=>2, UNKNOWN=>3);
sub is_hostname { 1 }
1;
''')
            (root / 'Net/SNMP.pm').write_text(r'''package Net::SNMP;
use strict;
use warnings;
use JSON::PP;
my $sessions = 0;
sub record {
    open my $fh, '>>', $ENV{TRACE} or die $!;
    print $fh encode_json($_[0]), "\n";
    close $fh;
}
sub session {
    my ($class, %args) = @_;
    record({session => \%args});
    return (undef, 'demo-user demo-auth-123 demo-priv-456')
        if $ENV{FAILURE} eq 'session';
    return (bless({id => ++$sessions}, $class), undef);
}
sub error { return 'demo-user demo-auth-123 demo-priv-456'; }
sub close {}
sub get_request {
    my ($self, %args) = @_;
    my $oids = $args{'-varbindlist'};
    record({oids => $oids});
    return undef if $ENV{FAILURE} eq 'auth' ||
        ($ENV{FAILURE} eq 'timeout' && ($ENV{EXTEND} || $self->{id} == 2));
    my %result = map {
        $_ => (/\.1\.5\.0$/ ? 'fixture' : /\.10\.1\.3\./ ? '0.25' : /\.10\.1\.100\./ ? 0 : '')
    } @$oids;
    if ($ENV{EXTEND}) {
        %result = ($oids->[0] => "OK: example | value=1\n", $oids->[1] => 1);
    }
    delete $result{$oids->[0]} if $ENV{FAILURE} eq 'missing' && @$oids > 1;
    $result{$oids->[0]} = 'noSuchInstance' if $ENV{FAILURE} eq 'invalid' && @$oids > 1;
    return \%result;
}
1;
''')
            log = root / 'trace'
            env = {**os.environ, 'PERL5LIB': str(root), 'TRACE': str(log),
                   'FAILURE': failure, 'EXTEND': '1' if EXTEND else ''}
            if target is None:
                target = ('-E', 'cb-etc') if EXTEND else ('-o', 'load')
            result = subprocess.run(
                ['perl', str(PLUGIN), '-H', 'fixture.invalid', *target, *options],
                env=env, capture_output=True, text=True, timeout=5,
            )
            trace = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        for secret in ('demo-user', 'demo-auth-123', 'demo-priv-456', 'demo-community'):
            self.assertNotIn(secret, result.stdout + result.stderr)
        return result, trace

    def test_authpriv_parameters_and_unchanged_monitoring_output(self):
        community = ('-C', 'demo-community') if EXTEND else ('-2', '-C', 'demo-community')
        legacy, legacy_trace = self.run_check(community)
        result, trace = self.run_check()
        self.assertEqual(result.returncode, 1 if EXTEND else 0, result.stdout)
        self.assertEqual((result.stdout, result.returncode), (legacy.stdout, legacy.returncode))
        self.assertEqual(len(trace), 2 if EXTEND else 4)
        self.assertEqual(len(legacy_trace), len(trace))
        for entry in trace[::2]:
            args = entry['session']
            self.assertEqual(args['-version'], 'snmpv3')
            self.assertNotIn('-community', args)
            self.assertEqual(args['-username'], 'demo-user')
            self.assertEqual(args['-authpassword'], 'demo-auth-123')
            self.assertEqual(args['-privpassword'], 'demo-priv-456')
            self.assertEqual(args['-authprotocol'], 'sha')
            self.assertEqual(args['-privprotocol'], 'aes')
        for entry in legacy_trace[::2]:
            self.assertEqual(entry['session']['-version'], 'snmpv2c')
        if EXTEND:
            self.assertEqual(trace[1]['oids'], [
                EXTEND_BASE + '2.' + EXTEND_INDEX, EXTEND_BASE + '4.' + EXTEND_INDEX,
            ])
            self.assertEqual(result.stdout, 'OK: example | value=1\n')
        else:
            self.assertEqual(trace[1]['oids'], [SYSNAME])
            self.assertEqual(trace[3]['oids'][:6:2], [LOAD + '3.' + str(i) for i in (1, 2, 3)])
            self.assertIn('1minLoad=0.25;', result.stdout)
            v1, v1_trace = self.run_check(())
            self.assertEqual(v1.stdout, result.stdout)
            self.assertEqual(v1.returncode, 0)
            self.assertTrue(all(e['session']['-version'] == 'snmpv1' for e in v1_trace[::2]))

    def test_invalid_options_fail_before_contacting_agent(self):
        invalid = [AUTH[:i] + AUTH[i + 2:] for i in (1, 3, 5)]
        invalid += [AUTH[1:], AUTH + ('-C', 'demo-community'),
                    AUTH + ('--authproto', 'invalid'), AUTH + ('--privproto', 'invalid'),
                    AUTH + ('--passwd=','--demo-auth-123'), AUTH + ('--privpass=',)]
        if not EXTEND:
            invalid.append(AUTH + ('-2',))
        for options in invalid:
            with self.subTest(options=options):
                result, trace = self.run_check(options)
                self.assertEqual(result.returncode, 3, result.stdout)
                self.assertEqual(trace, [])

    def test_failures_are_unknown_without_fallback_or_secret_diagnostics(self):
        options = AUTH if EXTEND else AUTH + ('-d',)
        for failure in ('session', 'auth', 'timeout', 'missing', 'invalid'):
            with self.subTest(failure=failure):
                result, trace = self.run_check(options, failure=failure)
                self.assertEqual(result.returncode, 3, result.stdout)
                sessions = [e['session'] for e in trace if 'session' in e]
                expected = 1 if EXTEND or failure in ('session', 'auth') else 2
                self.assertEqual([s['-version'] for s in sessions], ['snmpv3'] * expected)

    def test_case_insensitive_protocol_names(self):
        result, trace = self.run_check(AUTH + ('--authproto', 'SHA', '--privproto', 'AES128'))
        self.assertEqual(result.returncode, 1 if EXTEND else 0, result.stdout)
        self.assertEqual(trace[0]['session']['-authprotocol'], 'sha')
        self.assertEqual(trace[0]['session']['-privprotocol'], 'aes128')

    @unittest.skipIf(EXTEND, 'Only check_snmp.pl has an aggregate mode')
    def test_aggregate_uses_unknown_on_v3_request_failure(self):
        result, trace = self.run_check(AUTH, failure='timeout', target=('-o', 'ALL_P'))
        self.assertEqual(result.returncode, 3, result.stdout)
        self.assertEqual(len(trace), 4)
