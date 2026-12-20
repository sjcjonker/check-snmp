#!/usr/bin/perl -w
 
# Nagios plugin for netSNMP
# Original copyright (C) 2007 Guenther Stangl; original v3.0.0 (18 March 2008).
# Modified and maintained by Stijn Jonker, 2026. SPDX-License-Identifier: GPL-3.0-or-later.
 
my $latestVersion  = "3.1.0";
my $latestEdit     = "20. December 2026";
 
# TO DO list:
#
# check if newer netSNMP porvides more features
# check the Extend MIB or the Environment MIB
 
use strict;
use Getopt::Long;
use Net::SNMP;
use lib "/usr/lib/nagios/plugins/";
use utils qw($TIMEOUT %ERRORS);
 
# define minimum free thresholds... (in %)
# overwritten by command line options -w RAMwarn,SWAPwarn -c RAMcrit,SWAPcrrtt
my $RAMwarn = 1.0;
my $RAMcrit = 0.5;
my $SWAPwarn= 30.0;
my $SWAPcrit= 10.0;
 
# WORKAROUND: Nagios 3 passes "undef" for not set arguments
my $numA=@ARGV; my $i=0;
for ( $i=0; $i<=$numA; $i++) {
   if ( !defined($ARGV[$i]) ) {  $ARGV[$i]=" ";   }
}
 
if ($TIMEOUT > 15) { $TIMEOUT = 15; }  #overwrite from utils.
 
 
# netSNMP
my $netSNMPversion = '.1.3.6.1.4.1.2021.100.';
my $errorFlag = '100';
my $errorMsg = '101';
my $load = '.1.3.6.1.4.1.2021.10.1.';
my $proc = '.1.3.6.1.4.1.2021.2.1.';
my $disk = '.1.3.6.1.4.1.2021.9.1.';
my $mem  = '.1.3.6.1.4.1.2021.4.';
my $exec = '.1.3.6.1.4.1.2021.8.';
my $file = '.1.3.6.1.4.1.2021.15.1.';
my $laLoad1  = $load . '3.1';
my $laLoad5  = $load . '3.2';
my $laLoad15 = $load . '3.3';
my $ErLoad1  = $load . $errorMsg . '.1';
my $ErLoad5  = $load . $errorMsg . '.2';
my $ErLoad15 = $load . $errorMsg . '.3';
my $TotalSwap = '.1.3.6.1.4.1.2021.4.3.0';
my $AvailSwap = '.1.3.6.1.4.1.2021.4.4.0';
my $TotalMem  = '.1.3.6.1.4.1.2021.4.5.0';
my $AvailMem  = '.1.3.6.1.4.1.2021.4.6.0';
my $BufferMem  = '.1.3.6.1.4.1.2021.4.14.0';  # linux only, refere 'free -mt'
my $CachedMem  = '.1.3.6.1.4.1.2021.4.15.0';  # linux only
# HR MIB
my $HRUnitsMemOID  = '.1.3.6.1.2.1.25.2.3.1.4.101';
my $HRUsedMemOID  = '.1.3.6.1.2.1.25.2.3.1.6.101';
my $HRTotalMemOID  = '.1.3.6.1.2.1.25.2.3.1.5.101';
 
my $errflag = $ERRORS{'OK'};
my $LINE1 = "";   # container for the assembled message for fault
my $LINE2 = "";   # container for the assembled message with performance data
my $tmp = "";
my $ModeNice="Undefined check";
my $ES = 3;  # Exit Status
my ($session, $error, $dummy, $tmpOID);
 
my $opt_2;
my ($snmpv3, $login, $passwd, $privpass, $authproto, $privproto);
my ($opt_h, $opt_C, $opt_d, $opt_D, $opt_H, $opt_o, $opt_p, $opt_f, $opt_V, $opt_w, $opt_c, $opt_e, $opt_t, $opt_L, $opt_T);
$opt_D="udp";
$opt_p=161;
$opt_T="solaris";
 
Getopt::Long::Configure('bundling');
my $valid_options;
{
    # Getopt diagnostics can echo malformed arguments, including secrets.
    local $SIG{__WARN__} = sub {};
    $valid_options = GetOptions(
           'snmpv3' => \$snmpv3, 'login=s' => \$login, 'passwd=s' => \$passwd,
           'privpass=s' => \$privpass, 'authproto=s' => \$authproto,
           'privproto=s' => \$privproto,
           "2"   => \$opt_2, "v2c" => \$opt_2,
           "h"   => \$opt_h, "help"  => \$opt_h,
           "L"   => \$opt_L, "license"  => \$opt_L,
           "e=s" => \$opt_e, "expect=s" => \$opt_e,
           "C=s" => \$opt_C, "community=s" => \$opt_C,
           "d"   => \$opt_d, "ddebug" => \$opt_d,
           "D=s" => \$opt_D, "domain=s" => \$opt_D,
           "f"   => \$opt_f, "force" => \$opt_f,
           "H=s" => \$opt_H, "hostname=s" => \$opt_H,
           "o=s" => \$opt_o, "oid=s" => \$opt_o,
           "T=s" => \$opt_T, "type=s" => \$opt_T,
           "w=s" => \$opt_w, "warn=s" => \$opt_w,
           "c=s" => \$opt_c, "crit=s" => \$opt_c,
           "p=i" => \$opt_p, "port=i" => \$opt_p,
           "t=i" => \$opt_t, "timeout=i" => \$opt_t,
           "V"   => \$opt_V, "version" => \$opt_V
);
}
snmp_unknown('invalid arguments') unless $valid_options;
 
if ($opt_h) {
    print_help();
    exit $ERRORS{'UNKNOWN'};
}
 
if ($opt_V) {
    print_version();
    exit $ERRORS{'UNKNOWN'};
}
 
if ($opt_L) {
    print_license();
    exit $ERRORS{'UNKNOWN'};
}
 
my @security;
if ($snmpv3) {
    snmp_unknown('SNMPv3 conflicts with community-based options') if defined($opt_C) || $opt_2;
    snmp_unknown('SNMPv3 requires a login and both passphrases')
        unless defined($login) && length($login) && length($login) <= 32
            && defined($passwd) && length($passwd) && defined($privpass) && length($privpass);
    $authproto = lc($authproto // 'sha');
    $privproto = lc($privproto // 'aes');
    snmp_unknown('unsupported SNMPv3 authentication protocol') unless $authproto =~ /\A(?:sha|md5)\z/;
    snmp_unknown('unsupported SNMPv3 privacy protocol') unless $privproto =~ /\A(?:aes(?:128)?|des|3des(?:ede)?)\z/;

    # Net::SNMP derives authPriv from the presence of both passphrases.
    @security = (-version => 'snmpv3', -username => $login,
                 -authpassword => $passwd, -privpassword => $privpass,
                 -authprotocol => $authproto, -privprotocol => $privproto);
} else {
    snmp_unknown('SNMPv3 options require --snmpv3')
        if grep { defined $_ } ($login, $passwd, $privpass, $authproto, $privproto);
    @security = (-version => ($opt_2 ? 'snmpv2c' : 'snmpv1'), -community => ($opt_C // 'public'));
}

if (! utils::is_hostname($opt_H)){
    print_help();
    exit $ERRORS{"UNKNOWN"};
}
 
if (!defined($opt_o)) {
    print("Please specify OID to query!\n");
    print_help();
    exit $ERRORS{'UNKNOWN'};
}
 
 
my $expected;
if (defined $opt_e) {
    if ( ($opt_o !~ /exec_/ ) && ( $opt_o !~ /^(\.\d+)+$/) ) {
        print "Option -e, --expect only supported for 'exec_#' and 'OID'\n";
        print_help();
        exit $ERRORS{"UNKNOWN"};
    }
    $expected = eval { qr/$opt_e/ };
    snmp_unknown('invalid expected pattern') unless defined $expected;
}
 
 
if ($opt_o ne 'disk' && $opt_o ne 'mem' && $opt_o ne 'proc' && $opt_o !~ /exec_/ && $opt_o ne 'file' && $opt_o ne 'version' &&
    $opt_o ne 'load' && $opt_o !~ /^\d+$/ && $opt_o ne 'ALL' && $opt_o ne 'ALL_P' && $opt_o !~ /^(\.\d+)+$/) {
    print "Wrong parameter for -o, --oid ($opt_o) \n"; print_help();
    exit $ERRORS{"UNKNOWN"};
}
 
if ($opt_D) {
  if ($opt_D ne 'udp' && $opt_D ne 'udp6' && $opt_D ne 'tcp' && $opt_D ne 'tcp6') {
        print "Wrong parameter for -D, --domain ($opt_D) \}n"; print_help();
        exit $ERRORS{"UNKNOWN"};
  }
}
 
if ($opt_T) {
  if ($opt_T ne 'linux' && $opt_T ne 'solaris') {
        print "Wrong parameter for -T, --type ($opt_T) \}n"; print_help();
        exit $ERRORS{"UNKNOWN"};
  }
}
 
 
# are any memory thresholds options given?
if ( ($opt_w) && ($opt_c) ) {
 
  # check if OID to check is mem, then read warn and critical levels too or if default levels shall be used
  if ( ($opt_o =~ /mem/) || ($opt_o =~ /ALL/) ){
        if ($opt_w !~ /^\d+\.\d+,\d+\.\d+$/ ) {print "Illegal format for memory WARNING thresholds\n\n"; print_help(); exit $ERRORS{"UNKNOWN"}; }
        if ($opt_c !~ /^\d+\.\d+,\d+\.\d+$/ ) {print "Illegal format for memory CRITICAL thresholds\n\n"; print_help(); exit $ERRORS{"UNKNOWN"}; }
        ($RAMwarn,$SWAPwarn) = split(/,/, $opt_w);
        ($RAMcrit,$SWAPcrit) = split(/,/, $opt_c);
        if ($RAMwarn < $RAMcrit) { print "RAM WARNING thrshold must be greater than CRITICAL threshold!\n\n"; print_help(); exit $ERRORS{"UNKNOWN"}; }
        if ($SWAPwarn < $SWAPcrit) { print "SWAP WARNING thrshold must be greater than CRITICAL threshold!\n\n"; print_help(); exit $ERRORS{"UNKNOWN"}; }
        if ($opt_d) { print "DEBUG: memory thresholds: RAMwarn $RAMwarn, RAMcrit $RAMcrit, SWAPwarn $SWAPwarn, SWAPcrit $SWAPcrit\n";}
}
 
  if  ( ($opt_o !~ /mem/) && ($opt_o !~ /ALL/) )  { print "Memory WARNING/CRITICAL thresholds not applicaple for $opt_o!\n\n";print_help(); exit $ERRORS{"UNKNOWN"}; }
  # if ((($opt_o =~ /mem/) || ($opt_o =~ /ALL/) && (!$opt_w) && (!$opt_c) ){ print "DEBUG: using default Memory WARNING/CRITICAL thresholds.\n"; }
}  # end memory options
 
if (defined $opt_t) {
    snmp_unknown('timeout must be positive') if $opt_t < 1;
    $TIMEOUT = $opt_t;
}
 
# Just in case of problems, let's not hang Nagios
$SIG{'ALRM'} = sub {
    print ("net_SNMP ERROR: No response from $opt_H, port $opt_p TIMEOUT after ${TIMEOUT}s.\n");
    if (!$snmpv3 && $opt_o =~ /ALL/) { exit $ERRORS{"WARNING"}; }
    exit $ERRORS{"UNKNOWN"};
};
alarm($TIMEOUT);
 
 
if (! $opt_f) {
  # first test if SNMP responds at all by getting sysName.
  ($session, $error) = Net::SNMP->session(
    -timeout   => 5,
    -hostname  => $opt_H,
    @security,
    -domain    => $opt_D,
    -port      => $opt_p
  );
  if (!defined($session)) {
    # Net::SNMP diagnostics can contain credentials.
    snmp_unknown('cannot open SNMP session');
  }
  $dummy = getOID('.1.3.6.1.2.1.1.5.0');
    if (!valid_snmp_value($dummy)) {
        print "net_SNMP ERROR: No SNMP response from $opt_H, port $opt_p for sysName\n";
        exit $ERRORS{'UNKNOWN'};
    }
    if (defined ($session)) { $session->close; }
} else {
  if ($opt_d) { print "DEBUG: check is forced. no check for SNMP sysName\n";}
}
 
if ($opt_d) { print "DEBUG: SNMP logon...";}
($session, $error) = Net::SNMP->session(
    -timeout   => $TIMEOUT,
    -hostname  => $opt_H,
    @security,
    -domain    => $opt_D,
    -port      => $opt_p
);
 
if (!defined($session)) {
    # Net::SNMP diagnostics can contain credentials.
    snmp_unknown('cannot open SNMP session');
} else {
    if ($opt_d) { print " was successful. \n";}
}
 
# check ALL or just one specific host resource?
if ( $opt_o =~ /ALL/ ) {
        # do all checks and collect results
        my $MR = checkOID("mem");
        my $Mex = $ERRORS{$ES};
        if ($opt_d) { print "DEBUG: SH result $Mex for mem: $MR\n";}
        if ($Mex == 3) { print "System Health UNKNOWN. Please check SNMP agent on host!"; $session->close; exit 1; }
        my $MemPerf=$LINE2;  # append the perf data from the memory check to the final output
 
        my $DR = checkOID("disk");
        my $Dex = $ERRORS{$ES};
        if ($opt_d) { print "DEBUG: SH result $Dex for disk: $DR\n";}
        if ($Dex == 3) { print "System Health UNKNOWN. Please check SNMP agent on host!"; $session->close; exit 1; }
 
        my $LR = checkOID("load");
        # try to extract from plugin output to allow NagiosGrapher to read values.
        # output must be similar to check_load or uptime:  "load average: 1.53, 1.57, 1.52"
        my $index = index($LINE1, "load average:", 0);
        my $len   = length($LINE1);
        my $LV    = substr($LINE1, $index, ($len-$index));
        my $Lex = $ERRORS{$ES};
        if ($opt_d) { print "DEBUG: SH result $Lex for load: $LR\n";}
        if ($Lex == 3) { print "System Health UNKNOWN. Please check SNMP agent on host!"; $session->close; exit 1; }
        $LINE1=""; $LINE2="";
 
        my $Pex = 0; my $PV  = ""; my $PR = 0; my $PV2= "";
        if ( $opt_o =~ /ALL_P/ ) {
          $PR = checkOID("proc");
          $Pex = $ERRORS{$ES};
          $PV =""; if ($Pex >0) { $PV=" (" . $LINE1 . ")"; }
          $PV2 = "| " . $LINE2;
          if ($opt_d) { print "DEBUG: SH result $Pex for proc: $PR\n";}
          if ($Pex == 3) { print "System Health UNKNOWN. Please check SNMP agent on host!"; $session->close; exit 1; }
        }
 
        $session->close;
        # now compose overall output...
        my $CR = "Please check ";
        if ($Mex > 0 ) { $CR = $CR . "memory usage,"; }
        if ($Dex > 0 ) { $CR = $CR . "disks,"; }
        if ($Lex > 0 ) { $CR = $CR . "cpu load,"; }
        if ($Pex > 0 ) { $CR = $CR . "processes$PV,"; }
        my $Cex = $Mex + $Dex + $Lex + $Pex;
        #my $Cex = $Mex + $Dex + $Lex ;
        chop ($CR);   # remove last ","
        if ($opt_d) {print "DEBUG: total $Cex, $CR - Load: $LV\n";}
        $LINE1="System Health CRITICAL. $CR! - $LV $PV2";
        $ES="CRITICAL";
        if ($Cex == 0) {
                if ( $opt_o =~ /ALL_P/ ) { $LINE1=", processes"; } else { $LINE1=""; }
                $LINE1="System Health (mem, load, disk$LINE1) is OK. - $LV $PV2|$MemPerf";
                $ES="OK";
        }
        if ($Cex == 1) {
                $LINE1="System Health WARNING: $CR. - $LV $PV2|$MemPerf";
                $ES="WARNING";
        }
        print "$LINE1\n";
        exit (defined($ES) && exists($ERRORS{$ES}) ? $ERRORS{$ES} : $ERRORS{'UNKNOWN'});
}
else {   # check one parameter only
        if ($opt_d) {print "DEBUG: checking for $opt_o\n";}
        checkOID($opt_o);
        $session->close;
        if ($opt_d) { print "DEBUG: Result: $LINE1\n";}
        my $LINE1_tmp=$LINE1;
        # check for Performance data from exec statements and create LINE2
        if ($ModeNice eq "Execution") {
                ($LINE1,$LINE2) = split (/\|/, $LINE1_tmp);
                if ($opt_d) { print "DEBUG split into: $LINE1 ## $LINE2\n";}
                if (!defined($LINE1)) { $LINE1="- No result from exec call returned - Check plugin!"; $ES="UNKNOWN"; }
        }
        # limit pluginoutput to 163 chars  (excl. performance data)
        # on Nagios 3: 1024!!!
        if (length($LINE1) > 500) {
            $LINE1_tmp=substr($LINE1,0,500). "...";
            $LINE1=$LINE1_tmp;
        }
        if (!defined($LINE2)) { $LINE2="-"; }
        if ($opt_d) { print "debug ES: $ES ( $ERRORS{$ES} )\n";}
        # if ($ModeNice eq "Execution") {  print "$LINE1\n"; }   # Any performance data maust come from the exec return string!
        # else { print "$ModeNice $ES: $LINE1|$LINE2\n"; }   # with prefix
        # else { print "$LINE1|$LINE2\n"; }
        print "$LINE1|$LINE2\n";
        exit (defined($ES) && exists($ERRORS{$ES}) ? $ERRORS{$ES} : $ERRORS{'UNKNOWN'});
}
 
# - - - - - - - - - - - - - end.
 
 
# ============================================================================
sub snmp_unknown {
    print "UNKNOWN: $_[0]\n";
    exit $ERRORS{'UNKNOWN'};
}

sub request_oids {
    my ($oids) = @_;
    my $result = $session->get_request(-varbindlist => $oids);
    # A failed v3 request can indicate an authentication error. Do not treat
    # it as the end of a table or report a successful partial check.
    snmp_unknown('SNMPv3 GET failed (authentication, timeout or protocol error)')
        if $snmpv3 && !defined($result);
    return $result;
}

sub getOID {
    if ($opt_d) { print "   getting OIDs: @_\n";}
    my $result = request_oids(\@_);
    if (ref($result) eq 'HASH') {
         return $result->{$_[0]};
    } else {
        return undef;
    }
}
# ============================================================================
sub valid_snmp_value {
    my ($value) = @_;
    return defined($value) && !ref($value) &&
        $value !~ /\A\s*(?:noSuchInstance|noSuchObject|endOfMibView)\s*\z/i;
}

sub valid_counter {
    my ($value) = @_;
    return valid_snmp_value($value) && $value =~ /\A[0-9]{1,20}\z/;
}

sub checkOID {
    my $baseOID;  my $i;
    my $MODE = $_[0];
    if ($opt_d) { print "DEBUG MODE=$MODE\n";}
    if ($_[0] eq 'mem') {  $i = 0; } else { $i = 1; }
 
    if ($_[0] eq 'load') {
        $baseOID = $load;
        $ModeNice = "Load";
    } elsif ($_[0] eq 'proc') {
        $baseOID = $proc;
        $ModeNice = "Processes";
    } elsif ($_[0] eq 'disk') {
        $baseOID = $disk;
        $ModeNice = "Disk";
    } elsif ($_[0] eq 'mem') {
        $baseOID = $mem;
        $ModeNice = "Memory";
    } elsif ($_[0] eq 'file') {
        $baseOID = $file;
        $ModeNice = "File";
    } elsif ($_[0] eq 'version') {
        $baseOID = $netSNMPversion;
        $ModeNice = "netSNMP Version";
    } elsif ($_[0] =~ /exec_/) {
        $baseOID = $exec;
        $ModeNice = "Execution";
        my($dummy,$execP) = split(/_/,$_[0]);
        $baseOID = $exec . "1.". $errorFlag . "." . $execP;
    } elsif  ($_[0] =~ /^(\.\d+)+$/ ) {
        # just get the OID
        $ModeNice = "OID poll";
        $baseOID = $_[0];
 
    } else {
            if ($_[0] =~ /^\d+$/) {
                if ($opt_d) { print "DEBUG: unknown why prog runs into this\n";}
                $baseOID = $exec . $_[0] . '.';
                $ModeNice = "Exec";
            } else {
                $baseOID = $_[0];
            }
        $ModeNice = "OID";
    }
    if ($opt_d) { print "DEBUG: Determined baseOID as $baseOID and ModeNice as $ModeNice\n"; }
 
    #if ($opt_d) { print "DEBUG: Check if first query returned an errorflag\n"; }
    # my $tmpOID = $baseOID . $errorFlag . ".$i";
    # my $res = getOID($tmpOID);
    # if (!defined($res)) {
#       $LINE1 =  "Error obtaining OID $tmpOID! (no SNMP response?)";
#       $ES = 'UNKNOWN';
    # }
 
    # first query answered !
 
 
    if ($errflag == $ERRORS{'OK'}) {
        # =================================================  LOAD      ===
        if ($_[0] eq 'load') {
           $ES = 'OK';
           my $Load_copy="";
           my @flags = map { $load . $errorFlag . "." . $_ } 1 .. 3;
           my @loadOID= ($laLoad1, $ErLoad1, $laLoad5, $ErLoad5, $laLoad15, $ErLoad15, @flags);
           my $loadResult = request_oids(\@loadOID);
           my ($L1, $L5, $L15, $E1, $E5, $E15);
           if ($opt_d) { print "DEBUG: using OIDs @loadOID\n"; }
           if (ref($loadResult) eq 'HASH' &&
               !(grep { !valid_snmp_value($loadResult->{$_}) } @loadOID) &&
                !(grep { $loadResult->{$_} !~ /\A[01]\z/ } @flags)) {
                $L1 = $$loadResult{$laLoad1};   $E1 = $$loadResult{$ErLoad1};
                $L5 = $$loadResult{$laLoad5};   $E5 = $$loadResult{$ErLoad5};
                $L15= $$loadResult{$laLoad15};  $E15= $$loadResult{$ErLoad15};
                # Load values must be finite, non-negative numbers. Empty error
                # messages are normal, but missing/exception OIDs are not.
                if (grep { $_ !~ /\A[+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)\z/ }
                    ($L1, $L5, $L15)) {
                    $ES = 'UNKNOWN';
                    $LINE1 = 'Malformed SNMP load response';
                    $LINE2 = '';
                    return;
                }
           } else {
                $ES = 'UNKNOWN';
                $LINE1 = defined($loadResult) ? 'Malformed SNMP load response' : 'Unable to get OIDs!';
                $LINE2 = '';
                return;
           }
           if ( $ES =~ /OK/ ) {
           # compose message
                $LINE2 = "1minLoad=$L1;";      $Load_copy  = "load average: $L1, ";
                if (!$loadResult->{$flags[0]} && $E1 !~ "Load Average too")   { $LINE1  = "1min: $L1 OK, "; } else  { $ES="CRITICAL"; $LINE1 = length($E1) ? $E1 : "1min load threshold exceeded"; }
                $LINE2 .= "5minLoad=$L5;";     $Load_copy .= "$L5, ";
                if (!$loadResult->{$flags[1]} && $E5 !~ "Load Average too")   { $LINE1 .= "5min: $L5 OK, "; } else  { $ES="CRITICAL"; $LINE1 .= length($E5) ? $E5 : "5min load threshold exceeded"; }
                $LINE2 .= "15minLoad=$L15;";   $Load_copy .= "$L15";
                if (!$loadResult->{$flags[2]} && $E15 !~ "Load Average too")  { $LINE1 .= "15min: $L15"; } else { $ES="CRITICAL"; $LINE1 .= length($E15) ? $E15 : "15min load threshold exceeded" }
            }
            # make output Nagios Grapher compatible in case when result is WARNING or CRITICAL
            # $ES = "CRITICAL";   # for debugging only
            if ( ( $ES =~ /WARNING/ ) || ( $ES =~ /CRITICAL/ ) ) {
                $LINE1= $LINE1 . " " . $Load_copy;
            } else { $LINE1 = "load average: $L1, $L5, $L15"; }
 
        # =================================================  PROCESSES ===
        } elsif ($_[0] eq 'proc') {
            my $D; my @procOID; my ( $p1, $p2, $p3, $p4);
            $ES = 'OK';
            $i = NumEntries($baseOID);
            if ($opt_d) { print "DEBUG: Found $i entries in Table with baseOID $baseOID\n";}
            for ($D=1; $D<=$i; $D++)
            {
                $p1 =  $proc . "2.$D";      my $PN;
                $p2 =  $proc . "5.$D";      my $PC;
                $p3 =  $proc . "101.$D";    my $PE;
                my $flag = $proc . "100.$D";
                 @procOID = ( $p1, $p2, $p3, $flag);
                my $procResult = request_oids(\@procOID);
                if ($opt_d) { print "DEBUG: using OIDs @procOID\n"; }
                if (ref($procResult) eq 'HASH' &&
                    !(grep { !valid_snmp_value($procResult->{$_}) } @procOID) &&
                    length($procResult->{$p1}) &&
                    $procResult->{$p2} =~ /\A[0-9]+\z/ && $procResult->{$flag} =~ /\A[01]\z/) {
                  $PN = $procResult->{$p1};   $PC = $procResult->{$p2};   $PE = $procResult->{$p3};
                } else {
                  $ES = 'UNKNOWN';
                  $LINE1 = defined($procResult) ? 'Malformed SNMP process response' : 'Unable to get OIDs!';
                  $LINE2 = '';
                  return;
                }
 
                if ($opt_d) { print "Process  $PN runs $PC x\n";}
                  if ( !$procResult->{$flag} && ($PE !~ /Too/) && ($PE !~ /No/) ) {
                      $LINE1 =  $LINE1;                         # do not append OK procs to message
                  } else {
                      $LINE1 = $LINE1 . (length($PE) ? $PE : "$PN: process threshold exceeded") . ", ";
                      $ES = "CRITICAL";
                  }
                $LINE2 =  $LINE2 . "$PN=$PC; ";
            }  # for
 
            chop $LINE1; chop $LINE1; chop $LINE2;
            if ($ES =~ "OK" ) { $LINE1 = "All processes are running. $LINE2"; }
            if ( $i == 0 )    { $LINE1 = "No processes specified for monitoring (check snmpd.conf)"; $ES="UNKNOWN"; }
 
        # =================================================  DRIVES    ===
        } elsif ($_[0] eq 'disk') {
            my $D; my @diskOID; my ( $p1, $p2, $p3, $p4); my ($delta, $current);
            $ES = 'OK';
            $i = NumEntries($baseOID);
            if ($opt_d) { print "DEBUG: Found $i entries in Table with baseOID $baseOID\n";}
            for ($D=1; $D<=$i; $D++)
            {
                $p1 =  $disk . "2.$D";      my $PN;
                $p2 =  $disk . "9.$D";      my $PC;
                $p3 =  $disk . "101.$D";    my $PE;
                my $flag = $disk . "100.$D";
                 @diskOID = ( $p1, $p2, $p3, $flag);
                my $diskResult = request_oids(\@diskOID);
                if ($opt_d) { print "DEBUG: using OIDs @diskOID\n"; }
                if (ref($diskResult) eq 'HASH' &&
                    !(grep { !valid_snmp_value($diskResult->{$_}) } @diskOID) &&
                    length($diskResult->{$p1}) &&
                    $diskResult->{$p2} =~ /\A[0-9]+\z/ &&
                    $diskResult->{$p2} <= 100 && $diskResult->{$flag} =~ /\A[01]\z/) {
                  $PN = $diskResult->{$p1};   $PC = $diskResult->{$p2};   $PE = $diskResult->{$p3};
                } else {
                  $ES = 'UNKNOWN';
                  $LINE1 = defined($diskResult) ? 'Malformed SNMP disk response' : 'Unable to get OIDs!';
                  $LINE2 = '';
                  return;
                }
 
                if ($opt_d) { print "Drive ($PE) - $PN is $PC% full\n";}
                  if ( !$diskResult->{$flag} && ($PE !~ /less/) ) {
                      $LINE1 =  $LINE1;
                  } else {
                      #  the error code holds e.g. "/var: less than 15% free (= 85%)"
                      $_=$PE;
                      if (m/\sless than (.*?)% free\s\(=\s(.*?)%\)/)     {
                        ($delta,$current)=($1,$2);
                        if ($opt_d) { print "ALARM: check if critical or warning; delta=$delta, current=$current\n"; }
                        # if current level is threshold + half delta, then critical  (e.g. 85 + (15/2) = 92.5%)
                        if ($current > (100 - ($delta/2) ) ) { $ES = "CRITICAL"; }
                      }
                      $LINE1 = $LINE1 . (length($PE) ? $PE : "$PN: disk threshold exceeded") . ", ";
                      if ( $ES !~ /CRITICAL/ ) { $ES = "WARNING"; }
                  }
                $LINE2 =  $LINE2 . "$PN=$PC%;";
            }  # for
 
            chop $LINE1; chop $LINE1; chop $LINE2;
            if ($ES =~ "OK" ) { $LINE1 = "All drives are below threshold. Used: $LINE2"; }
            if ( $i == 0 )    { $LINE1 = "No drives specified for monitoring (check snmpd.conf)"; $ES="UNKNOWN"; }
 
 
        # =================================================  FILES    ===
        } elsif ($_[0] eq 'file') {
            my $D;
            $ES = 'OK';
            $i = NumEntries($baseOID);
            if ($opt_d) { print "DEBUG: Found $i entries in Table with baseOID $baseOID\n";}
            for ($D=1; $D<=$i; $D++)
            {
                $tmpOID = $file . "2.$D";
                my $Filename = getOID($tmpOID);
                if (valid_snmp_value($Filename) && length($Filename)) {
                   $tmpOID = $file . "3.$D";
                   my $Filesize = getOID($tmpOID);
                   #$LINE2=$LINE2 . "File ($tmpOID) - $Filename is $Filesize Kb big.\n";
                   $tmpOID = $file . "101.$D";
                   my $FileErr = getOID($tmpOID);
                    my $flag = getOID($file . "100.$D");
                    if (!valid_counter($Filesize) || !valid_snmp_value($FileErr) || !valid_counter($flag) || $flag > 1) {
                        $ES = 'UNKNOWN'; $LINE1 = 'Malformed SNMP file response'; $LINE2 = ''; return;
                    }
                   if (!$flag && $FileErr !~ /exceed/) {
                      #$LINE1 =  $LINE1 . "$Filename: $FileSize Kb, ";  # append good to message
                      $LINE1 = $LINE1;                        # do not append good files to message
                   } else {
                      $LINE1 = $LINE1 . (length($FileErr) ? $FileErr : "$Filename: file threshold exceeded") . ", ";
                      #$ES = "CRITICAL";
                      $ES = "WARNING";
                   }
                   $LINE2 =  $LINE2 . "$Filename=$Filesize"."Kb;";
                } else {
                   $ES = 'UNKNOWN';
                   $LINE1= "Unable to get OID $tmpOID!"; $LINE2 = ''; return;
                }
            }  # for
            chop $LINE1; chop $LINE1; chop $LINE2;
            if ($i == 0) { $ES = 'UNKNOWN'; $LINE1 = 'No files specified for monitoring'; }
             elsif ($ES =~ "OK" ) {
                $LINE1 = "All files are below threshold.";
            }
 
        # =================================================  VERSION    ===
        } elsif ($_[0] eq 'version') {
            $ES = 'OK';
            $tmpOID = $netSNMPversion . "2.0";
            my $SNMPversion = getOID($tmpOID);
            if (!valid_snmp_value($SNMPversion)) { $ES = 'UNKNOWN'; $LINE1= "Unable to get OID $tmpOID!"; return; }
 
            $tmpOID = $netSNMPversion . "3.0";
            my $SNMPdate = getOID($tmpOID);
            if (!valid_snmp_value($SNMPdate)) { $ES = 'UNKNOWN'; $LINE1= "Unable to get OID $tmpOID!"; return; }
            $_ = $SNMPdate, s/\$//g; $SNMPdate=$_;
 
            $LINE1="Running version $SNMPversion, $SNMPdate";
            $LINE2="n/a";
 
        # =================================================  MEMORY   ===
        } elsif ($_[0] eq 'mem') {
            my @memOIDs = ($TotalMem, $AvailMem, $TotalSwap, $AvailSwap);
            push @memOIDs, $BufferMem, $CachedMem if $opt_T eq 'linux';
            my $values = request_oids(\@memOIDs);
            if (ref($values) ne 'HASH' || (grep { !valid_counter($values->{$_}) } @memOIDs)) {
                $ES = 'UNKNOWN'; $LINE1 = 'Malformed or missing SNMP memory response'; $LINE2 = '';
                return;
            }

            # Calculate from raw kB values; rounding to whole MB before the
            # threshold comparison can hide low memory or a small swap area.
            my ($total, $free, $swap_total, $swap_free) = @{$values}{($TotalMem, $AvailMem, $TotalSwap, $AvailSwap)};
            if ($opt_T eq 'linux') {
                $free += $values->{$BufferMem} + $values->{$CachedMem};
            } elsif ($free == 0) {
                # Retain the historical Solaris host-resources fallback.
                my ($units, $used, $size) = map { getOID($_) } ($HRUnitsMemOID, $HRUsedMemOID, $HRTotalMemOID);
                if (!valid_counter($units) || !valid_counter($used) || !valid_counter($size) ||
                    $units == 0 || $size == 0 || $used > $size) {
                    $ES = 'UNKNOWN'; $LINE1 = 'Malformed SNMP host-resources memory response'; $LINE2 = '';
                    return;
                }
                $total = $units * $size / 1024;
                $free = $units * ($size - $used) / 1024;
            }

            if ($total <= 0 || $free > $total || $swap_free > $swap_total) {
                $ES = 'UNKNOWN'; $LINE1 = 'Inconsistent SNMP memory response'; $LINE2 = '';
                return;
            }
            my $ram_pct = $free / $total * 100;
            my $swap_pct = $swap_total ? $swap_free / $swap_total * 100 : 0;
            my $ram_state = $ram_pct < $RAMcrit ? 'CRITICAL' : $ram_pct < $RAMwarn ? 'WARNING' : 'OK';
            my $swap_state = !$swap_total ? 'OK' : $swap_pct < $SWAPcrit ? 'CRITICAL' : $swap_pct < $SWAPwarn ? 'WARNING' : 'OK';
            $ES = ($ram_state eq 'CRITICAL' || $swap_state eq 'CRITICAL') ? 'CRITICAL' :
                  ($ram_state eq 'WARNING' || $swap_state eq 'WARNING') ? 'WARNING' : 'OK';
            my $ram_display = $free < 2048 ? int($free) . ' kB' : int($free / 1024) . ' MB';
            $LINE1 = sprintf 'RAM %s %.1f%% (%s) free, Swap %s %.1f%% (%d MB) free.',
                $ram_state, $ram_pct, $ram_display, $swap_state, $swap_pct, int($swap_free / 1024);
            $LINE2 = sprintf 'TotalMem=%dMB; FreeMem=%dMB; TotalSwap=%dMB; FreeSwap=%dMB',
                int($total / 1024), int($free / 1024), int($swap_total / 1024), int($swap_free / 1024);
 
        # =================================================  EXEC   ===
        } elsif ($_[0] =~ 'exec_') {
            my($dummy,$execP) = split(/_/,$_[0]);
            # due to a bug in netNSMP, which executes the plugin for both polls to the error flag and the errorMsg, the
            # errormsg needs to be polled first.
 
            my $tmp1 = $exec . "1.". $errorFlag . "." . $execP;
            my $tmp2 = $exec . "1.". $errorMsg  . "." . $execP;
            my @execOIDs = ($tmp2, $tmp1);
            my $execResult = request_oids(\@execOIDs );
            # A malformed status must never reach the %ERRORS lookup or be
            # changed into OK by an expected-output match. Valid 0..3 statuses
            # retain the legacy explicit -e override behavior.
            if (ref($execResult) eq 'HASH' &&
                valid_snmp_value($execResult->{$tmp1}) &&
                valid_snmp_value($execResult->{$tmp2}) &&
                $execResult->{$tmp1} =~ /\A[0-3]\z/) {
                $LINE1= $$execResult{$tmp2};
                $ES= $$execResult{$tmp1};
            } else {
                $ES = 'UNKNOWN';
                $LINE1 = defined($execResult) ? 'Malformed SNMP exec response' : 'Unable to get OIDs!';
                $LINE2 = '';
                return;
            }
            $LINE2 = "";  # if a performance value is needed, this must be part of the output to contain a pipe
 
            # ATTENTION Dirty Hack:
            #  since netSNMP does execute twice, the exit status is lost on the second execution for log file checks.
            #  manully override exit status
            # if ($LINE1 =~ /LOG check: .[0-9]+ matches./ ) { $ES=1; }
 
 
            # normally ES holds the textual verison e.g. "OK"!!. so convert ErrorFlag value to text.
            if ($ES eq "0") { $ES = "OK"; }
            if ($ES eq "1") { $ES = "WARNING"; }
            if ($ES eq "2") { $ES = "CRITICAL"; }
            if ($ES eq "3") { $ES = "UNKNOWN"; }
 
            # check if an expected value was supplied on commandline
            if (defined $expected) {
                if ($LINE1 !~ $expected ) {
                    $ES = "CRITICAL";
                    $LINE1 = "Expected string (" . $opt_e . ") not found in: " . $LINE1;
                } else {
                    $ES = "OK";   # this overrides the result from error level variable
                    $LINE1 = "Expected string OK: " .  $LINE1;
                    }
            }
 
        # =============================================================
        } else {
            $ES="OK";
            $tmp = getOID($baseOID);
            if (!valid_snmp_value($tmp)) {
                $ES = 'UNKNOWN';
                $LINE1 = "Missing or malformed SNMP OID response";
                $LINE2 = '';
                return;
            }
            $LINE1 = "$baseOID = " . $tmp;
            # check if an expected value was supplied on commandline
            if (defined $expected) {
                if ($LINE1 !~ $expected ) {
                    $ES = "CRITICAL";
                    $LINE1 = "Expected string (" . $opt_e . ") not found in: " . $LINE1;
                } else {
                    $ES = "OK";  # this overrides the result from error level variable
                    $LINE1 = "Expected string OK: " .  $LINE1;
                    }
            }
        }
    }
}
 
sub print_license {
  print "
 
  Copyright (C) 2007 by Guenther Stangl
  email: gstangl\@upcbroadband.com
 
  Some code parts are used/modified from free internet sources.
 
  License Information:
  This program is free software; you can redistribute it and/or modify
  it under the terms of the GNU General Public License as published by
  the Free Software Foundation; either version 3 of the License, or
  (at your option) any later version.
 
  This program is distributed in the hope that it will be useful,
  but WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
  GNU General Public License for more details.
 
  You should have received a copy of the GNU General Public License
  along with this program; if not, see <http://www.gnu.org/licenses/>.
 
";
}
 
sub print_help {
    my $mmv=sprintf "%.1f",$RAMwarn; my $mmw=sprintf "%.1f",$SWAPwarn; my $mmd = "-w " . $mmv ."," . $mmw;
    $mmv=sprintf "%.1f",$RAMcrit; $mmw=sprintf "%.1f",$SWAPcrit; $mmd = $mmd . " -c " . $mmv ."," . $mmw;
    print_version();
    print "\nUsage: $0 -H Host [SNMP options] [-D dom] [-p port] [-f] -o proc|load|disk|exec_#|<OID> [-e regex] [-t timeout] [-d]\n";
    print   "       $0 -H Host [SNMP options] [-D dom] [-p port] [-f] -o mem [-w WARN -c CRIT] [-t timeout] [-T type] [-d]\n";
    print   "       $0 [-h]      print HELP screen\n";
    print   "       $0 [-V]      print VERSION number\n";
    print   "       $0 [-L]      print License\n";
    print   "
     -C, --community    Community name to use in queries. (default: public)
     -D, --domain       Transport Domain: udp, udp6, tcp or tcp6. (default: udp)
     -d, --debug        activate verbose output
     -H, --hostname     Hostname or IP to SNMP poll.
     -p, --port         Port number to send SNMP requests to. (default: 161)
     -t, --timeout      SNMP timeout (default: 15s)
     -2, --v2c          Use SNMPv2c (default remains SNMPv1).
     --snmpv3 --login USER --passwd AUTH --privpass PRIV [--authproto sha|md5] [--privproto aes|aes128|des|3des]
                        Use SNMPv3 authPriv. Defaults: SHA-1 and AES-128.
                        Both passphrases required. Conflicts with -2 and -C.
     -V, --version      Displays the check_netsnmp.pl version.
     -o, --oid          OID to query.  oid.$errorFlag is queried to check for errors and oid.$errorMsg.
                        Is queried for error message set by snmpd.  see below for options of -o
     -T, --type         Only for 'mem': Type of host linux|solaris (default: solaris); on Linux hosts buffers+checked are added
     -w, --warn         Only for 'mem': warning thresholds tuple for free RAM and SWAP: RAM_warn,SWAP_warn
     -c, --crit         Only for 'mem': critical thresholds tuple for free RAM and SWAP: RAM_crit,SWAP_crit
     -e, --expect       Only for 'OID' or 'exec': check returned result for expected string. (allows wildcards)
                        For more sophisitcated expects refer to check_snmp plugin.
 
      Shortcuts for -o, --oid are:
          mem    (.1.3.6.1.4.1.2021.4).     For use in conjunction with 'swap' keyword in snmpd.conf.
                                            if WARN and CRIT tuples are ommitted, default values are $mmd
          proc   (.1.3.6.1.4.1.2021.2.1).   For use in conjunction with 'proc' keyword in snmpd.conf.
          load   (.1.3.6.1.4.1.2021.10.1).  For use in conjunction with 'load' keyword in snmpd.conf.
          disk   (.1.3.6.1.4.1.2021.9.1).   For use in conjunction with 'disk' keyword in snmpd.conf.
          file   (.1.3.6.1.4.1.2021.9.1).   For use in conjunction with 'file' keyword in snmpd.conf.
          exec_#    Query the specified number in the 'exec' OID tree.    Sample: '-o exec_3'
          version   Query the version and date of netSNMP running on the target host.
          ALL       Queries mem, load and disk. outputs load values only. -w -c and -T can be provided.
          ALL_P     Same as 'ALL' including processes. -w -c and -T can be provided.
          <OID>     Query the specified OID.                              Sample '-o .1.3.6.1.2.1.1.4.0'
 
";
}
 
sub print_version {
        print "\nCheck netSNMP plugin for Nagios
  Current Version $latestVersion
  Last modified $latestEdit\n";
}
sub NumEntries {
    my ($base) = @_;
    my $idx = 1;
    while (1) {
        my $oid = $base . "100.$idx";
        my $result = request_oids([$oid]);
        if (!defined($result)) {
            # SNMPv1 has no exception varbinds. Only noSuchName is a normal end.
            return $idx - 1 if !$snmpv3 && !$opt_2 && $session->error_status() == 2;
            snmp_unknown('SNMP table scan failed');
        }
        snmp_unknown('Malformed SNMP table response')
            unless ref($result) eq 'HASH' && defined($result->{$oid}) && !ref($result->{$oid});
        my $value = $result->{$oid};
        return $idx - 1 if $value =~ /\A\s*(?:noSuchInstance|noSuchObject|endOfMibView)\s*\z/i;
        snmp_unknown('Malformed SNMP table error flag') unless $value =~ /\A[01]\z/;
        $idx++;
    }
}
