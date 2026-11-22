package Mail::MIMEDefang::OpenSMTPD;

# MIT License
#
# Copyright (c) 2022-2026 The McGrail Foundation
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

use strict;
use warnings;
use v5.16;

use Exporter 'import';
use IO::Select;
use IO::Socket::UNIX;
use Socket qw( SOCK_STREAM SHUT_WR );

use Mail::MIMEDefang;

our $VERSION = '1.0';

our @EXPORT_OK = qw(
    split_addr relay_hostname encode_command mx_request
    parse_mx_reply reply_to_decision
    parse_headers parse_results apply_header_ops
    stuff_line unstuff_line build_commands
    tls_macros
);

=head1 NAME

Mail::MIMEDefang::OpenSMTPD - helpers for the MIMEDefang OpenSMTPD filter

=head1 DESCRIPTION

This module holds the parts of filter-mimedefang.pl that do not need a
running smtpd(8): talking to mimedefang-multiplexor(8), parsing its answers
and the C<RESULTS> file, and rewriting message headers.  It is split out so
that it can be unit tested.

=head1 FUNCTIONS

=head2 split_addr($str)

Splits an smtpd(8) C<ip:port>, C<[ipv6]:port> or C<local> string into
C<($ip, $port)>.  The IP never has brackets.

=cut

sub split_addr {
    my ($str) = @_;
    return ( 'unknown', 0 ) unless defined $str and length $str;

    return ( $1, $2 ) if $str =~ /^\[([^\]]*)\]:(\d+)$/;     # [::1]:25
    return ( $1, 0 )  if $str =~ /^\[([^\]]*)\]$/;           # [::1]
    return ( $1, $2 ) if $str =~ /^([^:]+):(\d+)$/;          # 192.0.2.1:25
    return ( $str, 0 );    # local, unix:/path, bare IPv4/IPv6
}

=head2 relay_hostname($rdns, $ip)

Returns the host name the way MIMEDefang expects it: the reverse DNS name,
or the IP address in square brackets when there is none.

=cut

sub relay_hostname {
    my ( $rdns, $ip ) = @_;
    return "[$ip]"
        if not defined $rdns
        or $rdns eq ''
        or $rdns =~ /^<.*>$/
        or lc($rdns) eq 'unknown';
    return $rdns;
}

=head2 encode_command(@args)

Percent-encodes each argument and joins them with spaces, like
mimedefang(8) does.  Undefined and empty arguments become C<?>.

=cut

sub encode_command {
    return join ' ',
        map { ( defined $_ and length $_ ) ? percent_encode($_) : '?' } @_;
}

=head2 mx_request($socket_path, $timeout, $command)

Sends one newline-terminated command to the multiplexor and returns
everything it answers, or undef on failure.  A failed attempt is retried
once.

=cut

sub mx_request {
    my ( $path, $timeout, $cmd ) = @_;
    $timeout ||= 30;

    for my $try ( 1 .. 2 ) {
        my $c = IO::Socket::UNIX->new(
            Type    => SOCK_STREAM,
            Peer    => $path,
            Timeout => $timeout,
        ) or next;

        my $ok = eval {
            $c->autoflush(1);
            print {$c} "$cmd\n" or die "write: $!";
            $c->shutdown(SHUT_WR);
            1;
        };
        if ( not $ok ) { close $c; next; }

        my $buf = '';
        my $sel = IO::Select->new($c);
        while ( $sel->can_read($timeout) ) {
            my $n = $c->sysread( my $chunk, 4096 );
            last if not $n;
            $buf .= $chunk;
        }
        close $c;
        return $buf if length $buf;
    }
    return;
}

=head2 parse_mx_reply($text)

Parses an C<ok N message code dsn delay> answer to C<relayok>, C<helook>,
C<senderok> or C<recipok>.  Returns a hashref with C<status> (1 continue,
0 reject, -1 tempfail, 2 accept without further filtering, 3 discard),
C<message>, C<code>, C<dsn> and C<delay>, or undef if the text is not an
answer.

=cut

sub parse_mx_reply {
    my ($text) = @_;
    return undef unless defined $text;    ## no critic (ProhibitExplicitReturnUndef)
    $text =~ s/\s+$//;
    return undef    ## no critic (ProhibitExplicitReturnUndef)
        unless $text
        =~ /^ok\s+(-?\d+)(?:\s+(\S+))?(?:\s+(\S+))?(?:\s+(\S+))?(?:\s+(\d+))?/;
    my %r = (
        status  => $1,
        message => defined $2 ? percent_decode($2) : '',
        code    => defined $3 ? percent_decode($3) : '',
        dsn     => defined $4 ? percent_decode($4) : '',
        delay   => $5 // 0,
    );
    $r{message} = '' if $r{message} eq '?';
    return \%r;
}

=head2 reply_to_decision($reply, $default_text)

Turns a parsed multiplexor answer into C<($action, $text)>.  C<$action> is
one of C<proceed>, C<reject>, C<accept> (stop filtering this session) or
C<discard>; C<$text> is a complete SMTP reply such as C<550 5.7.1 go away>
for C<reject>.

=cut

sub reply_to_decision {
    my ( $r, $default ) = @_;
    return ( 'reject', '451 4.3.0 Temporary failure, please try again later.' )
        if not defined $r;

    my $st = $r->{status};
    return ( 'proceed', undef ) if $st == 1;
    return ( 'accept',  undef ) if $st == 2;
    return ( 'discard', undef ) if $st == 3;

    my ( $want, $defcode, $defdsn )
        = $st < 0 ? ( '4', '451', '4.7.1' ) : ( '5', '550', '5.7.1' );
    my $code = $r->{code} =~ /^${want}\d\d$/ ? $r->{code} : $defcode;
    my $dsn
        = $r->{dsn} =~ /^${want}\.\d{1,3}\.\d{1,3}$/ ? $r->{dsn} : $defdsn;
    my $msg = length $r->{message} ? $r->{message} : $default;
    $msg =~ s/[\r\n]+/ /g;
    return ( 'reject', "$code $dsn $msg" );
}

=head2 stuff_line($line) / unstuff_line($line)

Add or remove SMTP dot-stuffing on one line.

=cut

sub stuff_line   { my $l = shift; $l =~ s/^\./../; return $l }
sub unstuff_line { my $l = shift; $l =~ s/^\.(.+)$/$1/; return $l }

=head2 tls_macros($tls_string)

Converts the C<version:cipher:bits> string reported by smtpd(8) into the
Sendmail macros that MIMEDefang filters expect.

=cut

sub tls_macros {
    my ($s) = @_;
    return () unless defined $s and length $s;
    my ( $version, $cipher, $bits ) = split /:/, $s;
    my %m;
    $m{tls_version}  = $version if defined $version and length $version;
    $m{cipher}       = $cipher  if defined $cipher  and length $cipher;
    $m{cipher_bits}  = $bits    if defined $bits    and $bits =~ /^\d+$/;
    return %m;
}

#PART-B
1;
