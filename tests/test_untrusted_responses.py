"""Execute the actual Perl plugin against malformed and legitimate SNMP values."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

PLUGIN = Path(__file__).resolve().parents[1] / 'check_snmp.pl'
EXCEPTIONS = ('noSuchInstance', 'noSuchObject', 'endOfMibView')
LOAD = '.1.3.6.1.4.1.2021.10.1.'
EXEC = '.1.3.6.1.4.1.2021.8.1.'
DISK = '.1.3.6.1.4.1.2021.9.1.'
PROC = '.1.3.6.1.4.1.2021.2.1.'
MEM = '.1.3.6.1.4.1.2021.4.'
OID = '.1.3.6.1.2.1.1.4.0'
FILE = '.1.3.6.1.4.1.2021.15.1.'


class UntrustedResponses(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / 'Net').mkdir()
        (self.root / 'utils.pm').write_text('''package utils;
use Exporter 'import';
our @EXPORT_OK = qw($TIMEOUT %ERRORS);
our $TIMEOUT = 2;
our %ERRORS = (OK=>0, WARNING=>1, CRITICAL=>2, UNKNOWN=>3);
sub is_hostname { return 1; }
1;
''')
        (self.root / 'Net/SNMP.pm').write_text(r'''package Net::SNMP;
use JSON::PP;
sub session { return (bless({}, shift), undef); }
sub close {}
sub error_status { return 0; }
sub get_request {
    my ($self, %args) = @_;
    my @oids = @{$args{'-varbindlist'}};
    my $fixture = decode_json($ENV{FIXTURE} || '{}');
    my $load = '.1.3.6.1.4.1.2021.10.1.';
    my $exec = '.1.3.6.1.4.1.2021.8.1.';
    return undef if $fixture->{transport} &&
        ($oids[0] =~ /^\Q${load}\E/ || $oids[0] =~ /^\Q${exec}\E/);
    if ($oids[0] =~ /^\Q${exec}\E/) {
        die 'exec output must be queried before status' unless $oids[0] eq $exec . '101.1';
    }
    my %values;
    for my $oid (@oids) {
        if ($oid eq '.1.3.6.1.2.1.1.5.0') { $values{$oid} = 'fixture'; }
        elsif ($oid eq '.1.3.6.1.2.1.1.4.0') { $values{$oid} = 'fixture contact'; }
        elsif ($oid =~ /\.2021\.100\.(2|3)\.0$/) { $values{$oid} = 'fixture version'; }
        elsif ($oid =~ /\.2021\.15\.1\.(2|3|100|101)\.(1|2)$/) { $values{$oid} = $2 == 2 ? 'noSuchInstance' : $1 == 2 ? '/fixture' : $1 == 101 ? '' : 0; }
        elsif ($oid =~ /^\Q${load}\E3[.]([123])$/) { $values{$oid} = '0.' . $1; }
        elsif ($oid =~ /^\Q${load}\E101[.][123]$/) { $values{$oid} = ''; }
        elsif ($oid =~ /^\Q${load}\E100[.][123]$/) { $values{$oid} = 0; }
        elsif ($oid eq $exec . '101.1') { $values{$oid} = 'fixture output | count=7'; }
        elsif ($oid eq $exec . '100.1') { $values{$oid} = 0; }
        elsif ($oid =~ /^[.]1[.]3[.]6[.]1[.]4[.]1[.]2021[.]4[.](3|4|5|6|14|15)[.]0$/) {
            $values{$oid} = ($1 == 3 || $1 == 5) ? 1048576 : ($1 == 14 || $1 == 15) ? 1024 : 524288;
        }
        elsif ($oid =~ /^[.]1[.]3[.]6[.]1[.]4[.]1[.]2021[.](2|9)[.]1[.](2|5|9|100|101)[.](1|2)$/) {
            my ($table, $column, $row) = ($1, $2, $3);
            $values{$oid} = $row == 2 ? 'noSuchInstance' :
                $column == 100 ? 0 : $column == 101 ? '' :
                $column == 2 ? ($table == 9 ? '/' : 'fixtureproc') : 1;
        }
        else { die "unexpected fixture OID $oid"; }
        if ($fixture->{fields} && exists($fixture->{fields}->{$oid})) { $values{$oid} = $fixture->{fields}->{$oid}; }
        if (exists($fixture->{field}) && $fixture->{field} eq $oid) {
            if ($fixture->{missing}) { delete $values{$oid}; }
            else { $values{$oid} = $fixture->{value}; }
        }
    }
    return \%values;
}
1;
''')

    def run_plugin(self, mode, fixture=None, *extra):
        return subprocess.run(['perl', str(PLUGIN), '-H', 'fixture.invalid',
                               '-C', 'fixture-not-secret', '--oid', mode, *extra],
                              env={**os.environ, 'PERL5LIB': str(self.root),
                                   'FIXTURE': json.dumps(fixture or {})},
                              capture_output=True, text=True, timeout=5)

    def assert_code(self, result, expected):
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        self.assertNotIn('uninitialized', result.stderr)

    def test_perl_syntax(self):
        result = subprocess.run(['perl', '-c', str(PLUGIN)],
                                env={**os.environ, 'PERL5LIB': str(self.root)},
                                capture_output=True, text=True)
        self.assert_code(result, 0)

    def test_each_load_field_missing_or_exception_is_unknown(self):
        fields = [LOAD + f'{column}.{row}' for row in (1, 2, 3) for column in (3, 101)]
        for field in fields:
            for value in (None, *EXCEPTIONS, '  NOSUCHINSTANCE\n'):
                with self.subTest(field=field, value=value):
                    result = self.run_plugin('load', dict(field=field, value=value), '-2')
                    self.assert_code(result, 3)
                    self.assertIn('Malformed SNMP load response', result.stdout)
                    self.assertNotIn('minLoad=', result.stdout)
            self.assert_code(self.run_plugin('load', dict(field=field, missing=True)), 3)

    def test_load_numbers_reject_invalid_forms(self):
        for row in (1, 2, 3):
            for value in ('', 'text', '-1', 'NaN', 'Inf', '1.2.3', '1e9999', '1\n', [], {}):
                with self.subTest(row=row, value=value):
                    self.assert_code(self.run_plugin('load',
                        dict(field=LOAD + f'3.{row}', value=value)), 3)

    def test_valid_load_values_and_empty_error_messages_remain_ok(self):
        for value in ('0', '1', '1.25', '0.00', '+0.1', '.5'):
            with self.subTest(value=value):
                result = self.run_plugin('load', dict(field=LOAD + '3.1', value=value))
                self.assert_code(result, 0)
                self.assertIn(f'load average: {value}, 0.2, 0.3', result.stdout)

    def test_each_load_threshold_failure_stays_critical(self):
        for row in (1, 2, 3):
            result = self.run_plugin('load', dict(field=LOAD + f'101.{row}',
                                                 value='Load Average too high'))
            self.assert_code(result, 2)
            self.assertIn('Load Average too high', result.stdout)
            self.assertIn('load average: 0.1, 0.2, 0.3', result.stdout)

    def test_aggregate_modes_preserve_non_ok_mapping(self):
        for mode in ('ALL', 'ALL_P'):
            self.assert_code(self.run_plugin(mode, {}, '-2'), 0)
            self.assert_code(self.run_plugin(mode, dict(field=LOAD + '101.1',
                             value='Load Average too high'), '-2'), 2)
            result = self.run_plugin(mode, dict(field=LOAD + '3.1', value='NaN'), '-2')
            self.assert_code(result, 1)
            self.assertIn('System Health UNKNOWN', result.stdout)

    def test_exec_valid_codes_and_perfdata_remain_intact(self):
        for code in range(4):
            result = self.run_plugin('exec_1', dict(field=EXEC + '100.1', value=code))
            self.assert_code(result, code)
            self.assertIn('fixture output | count=7', result.stdout)

    def test_exec_invalid_status_cannot_be_overridden_by_expect(self):
        for value in (None, '', 99, -1, 4, '00', 'OK', '0\n', ' 0', *EXCEPTIONS, [], {}):
            for mode in ('exec_1', 'xexec_1'):
                with self.subTest(value=value, mode=mode):
                    result = self.run_plugin(mode, dict(field=EXEC + '100.1', value=value),
                                             '--expect', '.*', '-2', '-f')
                    self.assert_code(result, 3)
                    self.assertIn('Malformed SNMP exec response', result.stdout)
        self.assert_code(self.run_plugin('exec_1', dict(field=EXEC + '100.1', missing=True),
                                         '-e', '.*'), 3)

    def test_exec_bad_output_is_unknown(self):
        for value in (None, *EXCEPTIONS, [], {}):
            self.assert_code(self.run_plugin('exec_1', dict(field=EXEC + '101.1', value=value),
                                             '-e', '.*'), 3)
        self.assert_code(self.run_plugin('exec_1', dict(field=EXEC + '101.1', missing=True)), 3)
        self.assert_code(self.run_plugin('exec_1', dict(field=EXEC + '101.1', value='')), 3)

    def test_expect_overrides_valid_statuses_as_before(self):
        for code in range(4):
            fixture = dict(field=EXEC + '100.1', value=code)
            self.assert_code(self.run_plugin('exec_1', fixture, '-e', 'fixture output'), 0)
            self.assert_code(self.run_plugin('exec_1', fixture, '-e', 'absent'), 2)

    def test_transport_failure_remains_unknown(self):
        for mode in ('load', 'exec_1'):
            args = ('-e', '.*') if mode == 'exec_1' else ()
            result = self.run_plugin(mode, {'transport': True}, *args)
            self.assert_code(result, 3)
            self.assertIn('Unable to get OIDs!', result.stdout)
            self.assertNotIn('minLoad=', result.stdout)

    def test_disk_and_process_fields_missing_or_exception_are_unknown(self):
        for mode, base, count_column in (('disk', DISK, 9), ('proc', PROC, 5)):
            for column in (2, count_column, 101):
                field = base + str(column) + '.1'
                for fixture in ([dict(field=field, value=value)
                                 for value in (None, *EXCEPTIONS, [], {})]
                                + [dict(field=field, missing=True)]):
                    with self.subTest(mode=mode, column=column, fixture=fixture):
                        result = self.run_plugin(mode, fixture)
                        self.assert_code(result, 3)
                        self.assertIn('Malformed SNMP', result.stdout)

    def test_disk_and_process_invalid_counts_are_unknown(self):
        for mode, field in (('disk', DISK+'9.1'), ('proc', PROC+'5.1')):
            for value in ('', '-1', 'NaN', '1.5', '1\\n'):
                with self.subTest(mode=mode, value=value):
                    self.assert_code(self.run_plugin(mode, dict(field=field, value=value)), 3)
        self.assert_code(self.run_plugin('disk', dict(field=DISK+'9.1', value=101)), 3)

    def test_valid_disk_and_process_values_preserve_alarms(self):
        for mode, base in (('disk', DISK), ('proc', PROC)):
            self.assert_code(self.run_plugin(mode), 0)
            error = '/: less than 10% free (= 99%)' if mode == 'disk' else 'No fixtureproc process running'
            self.assert_code(self.run_plugin(mode, dict(field=base+'101.1', value=error)), 2)

    def test_memory_fields_fail_closed(self):
        for col in (3, 4, 5, 6, 14, 15):
            for value in (None, '', 'noSuchInstance', '-1', 'NaN', 'garbage', [], {}):
                with self.subTest(col=col, value=value):
                    result = self.run_plugin('mem', dict(field=MEM + f'{col}.0', value=value), '-T', 'linux')
                    self.assert_code(result, 3)
        self.assert_code(self.run_plugin('mem', dict(field=MEM+'5.0', value=0), '-T', 'linux'), 3)
        self.assert_code(self.run_plugin('mem', dict(field=MEM+'4.0', value=2000000), '-T', 'linux'), 3)
        self.assert_code(self.run_plugin('mem', {}, '-T', 'linux'), 0)

    def test_small_swap_and_zero_free_memory(self):
        for fixture, expected in (
            ({MEM+'3.0': 512, MEM+'4.0': 0}, 2),
            ({MEM+'3.0': 0, MEM+'4.0': 0}, 0),
            ({MEM+'6.0': 0, MEM+'14.0': 0, MEM+'15.0': 0}, 2),
            ({MEM+'3.0': 512, MEM+'4.0': 700}, 3),
        ):
            with self.subTest(fixture=fixture):
                self.assert_code(self.run_plugin('mem', {'fields': fixture}, '-T', 'linux'), expected)

    def test_oid_and_file_missing_cannot_report_ok(self):
        for value in (None, *EXCEPTIONS, [], {}):
            self.assert_code(self.run_plugin(OID, dict(field=OID, value=value), '-e', '.*'), 3)
            for column in (2, 3, 101):
                self.assert_code(self.run_plugin('file', dict(field=FILE+f'{column}.1', value=value)), 3)
        self.assert_code(self.run_plugin(OID, {}, '-e', 'fixture contact'), 0)
        self.assert_code(self.run_plugin(OID, {}, '-e', '['), 3)
        self.assert_code(self.run_plugin('file'), 0)
        self.assert_code(self.run_plugin('load', {}, '-t', '0'), 3)

    def test_numeric_agent_error_flags_are_honored_without_text(self):
        for mode, base, expected in (('load', LOAD, 2), ('disk', DISK, 1),
                                     ('proc', PROC, 2), ('file', FILE, 1)):
            with self.subTest(mode=mode):
                self.assert_code(self.run_plugin(mode, dict(field=base+'100.1', value=1)), expected)
                self.assert_code(self.run_plugin(mode, dict(field=base+'100.1', value=9)), 3)
