use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);
use experimental qw(bitwise);

use Test::More;
use Perl::Pure::TLS::AESGCM ();
use Perl::Pure::TLS::KeySchedule qw(expand_label);
use lib 't/lib';
use Trace;

plan skip_all => 'Set PURE_TLS_TEST_NATIVE=1 to test the embedded binary'
    unless $ENV{PURE_TLS_TEST_NATIVE};
require Perl::Pure::TLS::Native::AESGCM;
my $native = Perl::Pure::TLS::Native::AESGCM->new;

# RFC 8448 section 3. The AEAD sees the entire TLSInnerPlaintext,
# including the trailing content type, and the five-byte record header.
my %v = Trace::load();
my $data = pack('C*', 0 .. 49) . "\x17";
my @valid;
for my $case (
    ['s_hs', 0, 'encrypted_flight',   $v{flight} . "\x16"],
    ['c_hs', 0, 'encrypted_finished', "\x14\0\0\x20" . $v{client_finished} . "\x16"],
    ['s_ap', 0, 'encrypted_ticket',   $v{ticket} . "\x16"],
    ['s_ap', 1, 'server_data',        $data],
    ['c_ap', 0, 'client_data',        $data],
    ['s_ap', 2, 'server_close',       "\1\0\x15"],
    ['c_ap', 1, 'client_close',       "\1\0\x15"],
) {
    my ($secret, $seq, $name, $expected) = $case->@*;
    my $key = expand_label($v{$secret}, 'key', '', 16);
    my $nonce = expand_label($v{$secret}, 'iv', '', 12) ^. pack('x8N', $seq);
    my @args = ($key, $nonce, substr($v{$name}, 0, 5), substr($v{$name}, 5));
    is $native->open(@args), $expected, "RFC 8448 $name";
    @valid = @args if $name eq 'server_data';
}

for my $case (
    [0, 15, 'key'], [1, 11, 'nonce'], [2, 4, 'header'],
    [3, 0, 'first ciphertext byte'], [3, length($data) - 1, 'last ciphertext byte'],
    map { [3, length($data) + $_, "tag byte $_"] } 0 .. 15
) {
    my ($field, $offset, $name) = $case->@*;
    my @args = @valid;
    vec($args[$field], $offset, 8) ^= 1;
    my $got = eval { $native->open(@args) };
    like $@, qr/AES-GCM authentication failed/, "reject changed $name";
    is $got, undef, 'no plaintext returned';
}
is $native->open(@valid), $data, 'valid record still opens after rejected records';

# Moving a byte between fields leaves the concatenated buffer unchanged.
# Check the individual field lengths before crossing the native boundary.
for my $i (0 .. 2) {
    for my $delta (-1, 1) {
        my @args = @valid;
        my $pair = $args[$i] . $args[$i + 1];
        my $n = length($args[$i]) + $delta;
        @args[$i, $i + 1] = (substr($pair, 0, $n), substr($pair, $n));
        ok !eval { $native->open(@args); 1 }, "reject field boundary $i shifted by $delta";
    }
}
ok !eval { $native->open(@valid[0 .. 2]); 1 }, 'reject a missing argument';
ok !eval { $native->open(@valid, ''); 1 }, 'reject an extra argument';
for my $i (0 .. 3) {
    my $characters = $valid[$i];
    utf8::upgrade($characters);
    for my $bad (undef, [], $characters, "\x{100}" x length($valid[$i])) {
        my @args = @valid;
        $args[$i] = $bad;
        ok !eval { $native->open(@args); 1 }, "require bytes in field $i";
    }
}
for my $n (0, 1, 15) {
    ok !eval { $native->open(@valid[0 .. 2], substr($valid[3], 0, $n)); 1 },
        "reject $n bytes without a complete tag";
}

# Compare against Perl across block and record boundaries, changing the
# key with the nonce held fixed. Include an authenticated empty string.
# Always exercise the portable path. Never force optional instructions.
my @dispatch = ("\0");
unshift @dispatch, $native->{dispatch} if ord($native->{dispatch});
my $bytes = pack('C*', 0 .. 255) x 65;
for my $n (0, 1, 15, 16, 17, 63, 64, 65, 255, 256, 257, 4096, 16384, 16385, 16386) {
    my $plain = substr($bytes, 0, $n);
    my $nonce = pack('x8N', $n);
    my $header = pack('Cnn', 23, 0x0303, $n + 16);
    for my $key ("\0" x 16, "\xff" x 16) {
        my $sealed = Perl::Pure::TLS::AESGCM::seal($key, $nonce, $header, $plain);
        my @args = ($key, $nonce, $header, $sealed);
        if ($n > 16385) {
            ok !eval { $native->open(@args); 1 }, 'reject an authentic oversized record';
            next;
        }
        for my $dispatch (@dispatch) {
            my $path = ord($dispatch) ? 'auto' : 'portable';
            local $native->{dispatch} = $dispatch;
            my $got = $native->open(@args);
            ok defined($got) && !utf8::is_utf8($got) && $got eq $plain,
                "$path opens $n bytes sealed by Perl";
            my @bad = @args;
            vec($bad[3], $n, 8) ^= 1;
            eval { $native->open(@bad) };
            like $@, qr/AES-GCM authentication failed/, "$path rejects a bad tag for $n bytes";
        }
    }
}
done_testing;
