"""Run the real plugin against finite SNMP tables, including v2 exceptions."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

PLUGIN = Path(__file__).resolve().parents[1] / 'check_snmp.pl'


class TableEndTests(unittest.TestCase):
    def test_table_end_and_health_results(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'Net').mkdir()
            (root / 'utils.pm').write_text("""package utils;
use Exporter 'import';
our @EXPORT_OK = qw($TIMEOUT %ERRORS);
our $TIMEOUT = 2;
our %ERRORS = (OK=>0, WARNING=>1, CRITICAL=>2, UNKNOWN=>3);
sub is_hostname { return 1; }
1;
""")
            (root / 'Net/SNMP.pm').write_text(r'''package Net::SNMP;
sub session {
    my ($class, %args) = @_;
    return (bless({version => $args{'-version'}, requests => 0}, $class), undef);
}
sub get_request {
    my ($self, %args) = @_;
    die "table scan did not terminate\n" if ++$self->{requests} > 20;
    my %result;
    for my $oid (@{$args{'-varbindlist'}}) {
        if ($oid eq '.1.3.6.1.2.1.1.5.0') {
            $result{$oid} = 'fixture';
            next;
        }
        $oid =~ /^\.1\.3\.6\.1\.4\.1\.2021\.(2|9)\.1\.(\d+)\.(\d+)$/
            or die "unexpected OID $oid";
        my ($table, $column, $row) = ($1, $2, $3);
        if ($row > $ENV{ROWS}) {
            if ($self->{version} eq 'snmpv1' || $ENV{TABLE_FAILURE}) {
                $self->{status} = $ENV{TABLE_FAILURE} ? 0 : 2;
                return undef;
            }
            $result{$oid} = $ENV{EXCEPTION};
        } elsif ($column == 100) {
            $result{$oid} = $ENV{UNHEALTHY} && $row == 2 ? 1 : 0;
        } elsif ($column == 2) {
            $result{$oid} = $table == 2 ? "process$row" : "/disk$row";
        } elsif ($column == 5 || $column == 9) {
            $result{$oid} = $table == 2 ? 1 : 20;
        } elsif ($column == 101) {
            $result{$oid} = !$ENV{UNHEALTHY} || $row != 2 ? '' :
                $table == 2 ? 'No process2 process running' :
                '/disk2: less than 10% free (= 99%)';
        } else { die "unexpected column $column"; }
    }
    return \%result;
}
sub error_status { return $_[0]->{status} || 0; }
sub close { return 1; }
1;
''')
            for mode in ('disk', 'proc'):
                for version in ('v1', 'noSuchInstance', 'noSuchObject', 'endOfMibView'):
                    for rows, unhealthy, expected in ((2, 0, 0), (2, 1, 2), (0, 0, 3)):
                        with self.subTest(mode=mode, version=version, rows=rows, unhealthy=unhealthy):
                            env = {**os.environ, 'PERL5LIB': str(root), 'EXCEPTION': version,
                                   'ROWS': str(rows), 'UNHEALTHY': str(unhealthy)}
                            flags = [] if version == 'v1' else ['-2']
                            result = subprocess.run(
                                ['perl', str(PLUGIN), '-H', 'fixture.invalid', '-C', 'fixture',
                                 '-o', mode, *flags], env=env, capture_output=True, text=True, timeout=5)
                            self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                            self.assertNotIn('TIMEOUT', result.stdout)
                            if rows:
                                self.assertIn('/disk2' if mode == 'disk' else 'process2', result.stdout)
                            else:
                                self.assertIn('specified for monitoring', result.stdout)

            # A timeout after healthy rows must not masquerade as table end.
            for mode in ('disk', 'proc'):
                for flags in ([], ['-2']):
                    env = {**os.environ, 'PERL5LIB': str(root), 'ROWS': '2',
                           'UNHEALTHY': '0', 'TABLE_FAILURE': '1'}
                    result = subprocess.run(
                        ['perl', str(PLUGIN), '-H', 'fixture.invalid', '-C', 'fixture',
                         '-o', mode, *flags], env=env, capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, 3, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
