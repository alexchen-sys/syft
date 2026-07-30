package Text::CSV;

use strict;
use Exporter;
use Carp;

use vars qw( $VERSION $DEBUG @ISA @EXPORT_OK %EXPORT_TAGS );

BEGIN {
    $VERSION = '2.06';
    @ISA     = qw( Exporter );
    $DEBUG   = 0;
}

1;
