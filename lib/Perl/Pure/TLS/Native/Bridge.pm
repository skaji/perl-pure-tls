use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::Native::Bridge;

use Config;
use Compress::Raw::Zlib qw(Z_STREAM_END);
use Digest::SHA qw(sha256_hex);
use DynaLoader ();
use MIME::Base64 qw(decode_base64);
use POSIX ();

# Restrict the XSUB to the ABI families we exercise. A wrong entry point
# can crash the interpreter before an eval has a chance to recover.
sub target () {
    my $minor = (split /\./, sprintf('%vd', $^V))[1];
    die "Unsupported native Perl ABI" unless $^V ge v5.24.0 && $^V lt v5.45.0
        && !($minor % 2) && $Config{usedl} && $Config{ptrsize} == 8
        && $Config{ccflags} !~ /-DPERL_RC_STACK\b/
        && $Config{sizesize} == 8 && $Config{i32size} == 4 && $Config{intsize} == 4
        && $Config{byteorder} eq '12345678' && !${^TAINT};
    die "Unsupported native platform" unless $^O eq 'linux' || $^O eq 'darwin';
    my $machine = (POSIX::uname())[4];
    my $arch = $machine eq 'x86_64' ? 'amd64'
             : $machine =~ /\A(?:arm64|aarch64)\z/ ? 'arm64' : die "Unsupported native CPU";
    return "$^O-$arch";
}

my sub write_image ($fh, $bytes) {
    binmode $fh, ':raw' or die "Cannot set native image mode: $!";
    my $offset = 0;
    while ($offset < length $bytes) {
        my $n = syswrite($fh, $bytes, length($bytes) - $offset, $offset);
        die "Cannot write native image: $!" unless $n;
        $offset += $n;
    }
}

my sub loader_error () {
    my $error = DynaLoader::dl_error() // 'unknown loader error';
    $error =~ s/\0+\z//;
    return $error;
}

my sub load_memfd ($bytes) {
    require Perl::Pure::TLS::Native::Memfd;
    my $fh = Perl::Pure::TLS::Native::Memfd::create() or return;
    write_image($fh, $bytes);
    return unless Perl::Pure::TLS::Native::Memfd::seal($fh);
    my $path = '/proc/self/fd/' . fileno $fh;
    my $lib = DynaLoader::dl_load_file($path, 0) or return;
    return { lib => $lib, path => $path, fh => $fh };
}

my sub load_file ($bytes) {
    require File::Temp;
    # A writable parent without the sticky bit would let another user
    # replace the name before dlopen. Ignore environment overrides.
    my @stat = stat '/tmp';
    die "Unsafe native temporary directory" unless @stat && -d _ && $stat[4] == 0
        && (!($stat[2] & 0022) || ($stat[2] & 01000));
    my $fh = File::Temp->new(DIR => '/tmp', UNLINK => 1);
    write_image($fh, $bytes);
    my $path = $fh->filename;
    my $lib = DynaLoader::dl_load_file($path, 0) or die "Load native image: " . loader_error();
    # File::Temp removes the file when the handle leaves scope, also on errors.
    return { lib => $lib, path => $path };
}

our ($input, $output);
sub _collect ($bytes) {
    die "Native bridge requires bytes" if !defined($bytes) || ref($bytes) || utf8::is_utf8($bytes);
    $input = $bytes;
}

my sub load_image ($digest, $encoded, $mode) {
    my $compressed = decode_base64($encoded);
    my $stream = Compress::Raw::Zlib::Inflate->new or die "Cannot initialize native image decompressor";
    my $bytes = '';
    die "Corrupt native image" unless $stream->inflate($compressed, $bytes) == Z_STREAM_END
        && !length($compressed) && length($bytes) && sha256_hex($bytes) eq $digest;

    my $handle;
    if ($mode eq 'auto' && $^O eq 'linux') {
        local $@;
        $handle = eval { load_memfd($bytes) };
    }
    return $handle // load_file($bytes);
}

# Only pass trusted images built into the application. The digest catches
# packaging errors and identifies a loaded image. It cannot establish trust.
my %loaded;
sub load ($class, $operation, $images, $mode = 'auto') {
    die "Invalid native operation" unless $operation =~ /\A[a-z][a-z0-9_]*\z/;
    die "Unknown native loader" unless $mode eq 'auto' || $mode eq 'file';
    my $target = target();
    my $image = $images->{$target} or die "No native image for $target";
    my ($digest, $encoded) = $image->@*;
    # Retain each mapping and its fd even if symbol lookup fails. dlopen
    # can cache /proc/self/fd/N by name after that descriptor is recycled.
    my $handle = $loaded{$digest} //= load_image($digest, $encoded, $mode);
    return $handle->{calls}{$operation} if $handle->{calls}{$operation};
    my $id = $operation . '_' . $digest;
    my $symbol = "bridge_v1_${operation}_" . ($Config{usemultiplicity} ? 'multi' : 'single');
    $symbol .= '_wide' if $^V ge v5.40.0;
    my $addr = DynaLoader::dl_find_symbol($handle->{lib}, $symbol)
        or die "Missing $symbol: " . loader_error();
    my $invoke = DynaLoader::dl_install_xsub(__PACKAGE__ . "::_invoke_$id", $addr, $handle->{path})
        or die "Cannot register $symbol";
    return $handle->{calls}{$operation} = sub ($bytes) {
        local ($input, $output);
        $invoke->($bytes);
        return $output;
    };
}

1;
