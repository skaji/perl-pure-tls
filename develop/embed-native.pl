use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Compress::Zlib qw(compress);
use Digest::SHA qw(sha256_hex);
use File::Path qw(make_path);
use MIME::Base64 qw(encode_base64);

my sub read_file ($path) {
    open my $fh, '<:raw', $path or die "Read $path: $!";
    local $/;
    return <$fh>;
}

# Name the targets explicitly so stale binaries cannot enter the script.
die "Usage: $0 darwin-arm64 [linux-amd64 ...]\n" unless @ARGV;
my %targets;
for (@ARGV) {
    die "Bad target $_" unless /\A(?:linux|darwin)-(?:arm64|amd64)\z/ && !$targets{$_}++;
}

for my $operation (qw(receive reverse)) {
    my $test = $operation eq 'reverse';
    my $dir = ($test ? 'build/test' : 'build/lib') . '/Perl/Pure/TLS/Native';
    my $name = $test ? 'Reverse' : 'Images';
    make_path($dir);
    my $path = "$dir/$name.pm";
    my $source = <<'HEADER';
use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

HEADER
    $source .= "package Perl::Pure::TLS::Native::$name;\n\n";
    if (!$test) {
        for my $file (sort glob 'native/crypto/*/LICENSE') {
            my $license = read_file($file);
            $license =~ s/^/# /mg;
            $source .= "# $file\n$license\n";
        }
    }
    $source .= "sub images () {\n    return {\n";
    for my $target (sort keys %targets) {
        my $bytes = read_file("build/$operation-$target");
        my $digest = sha256_hex($bytes);
        my $encoded = encode_base64(compress($bytes, 9));
        $source .= "        '$target' => ['$digest', <<'IMAGE'\n$encoded" . "IMAGE\n        ],\n";
    }
    $source .= "    };\n}\n\n1;\n";
    open my $fh, '>:raw', $path or die "Create $path: $!";
    print {$fh} $source or die "Write $path: $!";
    close $fh or die "Close $path: $!";
    say "$path: " . length($source) . ' bytes';
}
