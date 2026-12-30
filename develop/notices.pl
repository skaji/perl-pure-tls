use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use JSON::PP qw(decode_json);
use File::Basename qw(dirname);

# Use Cargo's local copy of each exact version. Run after cargo fetch.
open my $info, '-|', qw(cargo metadata --offline --locked --format-version 1 --manifest-path native/Cargo.toml)
    or die "Cannot run cargo: $!";
my $meta = decode_json(do { local $/; <$info> });
close $info or die "cargo metadata failed";
my %license = (
    'aws-lc-rs' => 'LICENSE', 'aws-lc-sys' => 'LICENSE',
    'rustls' => 'LICENSE-ISC', 'rustls-pki-types' => 'LICENSE-MIT',
    'rustls-webpki' => 'LICENSE', 'once_cell' => 'LICENSE-MIT',
    'subtle' => 'LICENSE', 'untrusted' => 'LICENSE.txt', 'zeroize' => 'LICENSE-MIT',
);

my sub include_notice ($name, $path) {
    open my $fh, '<:raw', $path or die "Read $path: $!";
    local $/;
    my $notice = <$fh>;
    $notice =~ s/<year> <copyright holders>/The Rust Project Developers/ if $name eq 'Rust standard library';
    $notice =~ s/[ \t\r]+$//mg;
    $notice =~ s/\s+\z//;
    print "\n$name\n", '=' x length($name), "\n\n$notice\n";
}

binmode STDOUT, ':raw';
say "Third-party notices for the compiled TLS libraries";
for my $pkg (sort { $a->{name} cmp $b->{name} } $meta->{packages}->@*) {
    my $name = $pkg->{name};
    my $file = delete $license{$name} // next;
    include_notice("$name $pkg->{version}", dirname($pkg->{manifest_path}) . "/$file");
}
die "Missing licenses: ", join(', ', keys %license) if %license;
chomp(my $root = `rustc --print sysroot`);
include_notice('Rust standard library', "$root/share/doc/rust/licenses/MIT.txt");
