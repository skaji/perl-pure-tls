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

# Catch mislabeled artifacts when collecting images from several machines.
# This is a packaging check. Build every input from trusted source.
my sub check_image ($bytes, $target, $operation) {
    my ($os, $arch) = split /-/, $target;
    if ($os eq 'linux') {
        my $cpu = $arch eq 'amd64' ? 62 : 183;
        die "Expected an ELF64 shared object for $target\n"
            unless substr($bytes, 0, 6) eq "\x7fELF\x02\x01"
                && substr($bytes, 16, 4) eq pack('vv', 3, $cpu);
    } else {
        my $cpu = $arch eq 'amd64' ? 0x01000007 : 0x0100000c;
        die "Expected a Mach-O bundle for $target\n"
            unless substr($bytes, 0, 8) eq pack('VV', 0xfeedfacf, $cpu)
                && substr($bytes, 12, 4) eq pack('V', 8);
    }
    for my $abi (qw(single single_wide multi multi_wide)) {
        my $symbol = "bridge_v1_${operation}_$abi";
        die "Missing $symbol in $target\n" if index($bytes, "$symbol\0") < 0;
    }
}

# Only include requested targets.
die "Usage: $0 darwin-arm64 [linux-amd64 ...]\n" unless @ARGV;
my %targets;
for (@ARGV) {
    die "Bad target $_" unless /\A(?:linux|darwin)-(?:arm64|amd64)\z/ && !$targets{$_}++;
}

for my $operation (qw(tls reverse)) {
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
        for my $file (qw(native/crypto/bearssl/LICENSE native/crypto/sse2neon/LICENSE)) {
            my $license = read_file($file);
            $license =~ s/^/# /mg;
            $source .= "# $file\n$license\n";
        }
    }
    $source .= "sub images () {\n    return {\n";
    for my $target (sort keys %targets) {
        my $bytes = read_file("build/$operation-$target");
        check_image($bytes, $target, $operation);
        my $digest = sha256_hex($bytes);
        my $compressed = compress($bytes, 9) // die "Compress $operation for $target\n";
        my $encoded = encode_base64($compressed);
        $source .= "        '$target' => ['$digest', <<'IMAGE'\n$encoded" . "IMAGE\n        ],\n";
    }
    $source .= "    };\n}\n\n1;\n";
    open my $fh, '>:raw', $path or die "Create $path: $!";
    print {$fh} $source or die "Write $path: $!";
    close $fh or die "Close $path: $!";
    say "$path: " . length($source) . ' bytes';
}
