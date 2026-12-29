use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use App::FatPacker;
use Cwd qw(abs_path);

my ($http, $script) = @ARGV;
die "Usage: $0 path/to/HTTP-Tiny/lib [script.pl]\n"
    unless @ARGV && @ARGV <= 2 && -f "$http/HTTP/Tiny.pm";
$script //= 'eg/native-get.pl';
my $packer = App::FatPacker->new;
my %files;
$packer->collect_files(abs_path('lib'), \%files);
$files{'HTTP/Tiny.pm'} = $packer->load_file("$http/HTTP/Tiny.pm");
die "Expected skaji/HTTP-Tiny\n" unless $files{'HTTP/Tiny.pm'} =~ /SSL_backend/;
my $images = 'Perl/Pure/TLS/Native/Images.pm';
die "Run develop/embed-native.pl first\n" unless -f "build/lib/$images";
$files{$images} = $packer->load_file("build/lib/$images");
my ($shebang, $body) = $packer->load_main_script($script);
say $shebang || '#!/usr/bin/env perl';
say $packer->fatpack_code(\%files);
print $body;
