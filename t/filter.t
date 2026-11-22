use strict;
use warnings;

use Test::Most;

require './filter-mimedefang.pl';

sub t_helo
{
  my @s = ();
  my $res = helo_check('ehlo', @s);
  is($res, 'proceed');
}

