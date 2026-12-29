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
require Perl::Pure::TLS::Native::Crypto;
my $native = Perl::Pure::TLS::Native::Crypto->new;

# Always exercise the portable path. Never force optional instructions.
my @dispatch = ("\0");
unshift @dispatch, $native->{dispatch} if ord($native->{dispatch});

my sub check_record ($secret, $seq, $wire, $plain, $name) {
    my $key = expand_label($secret, 'key', '', length($secret) == 32 ? 16 : 32);
    my $nonce = expand_label($secret, 'iv', '', 12) ^. pack('x8N', $seq);
    my @params = ($key, $nonce, substr($wire, 0, 5));
    my $sealed = substr($wire, 5);
    for my $dispatch (@dispatch) {
        my $path = ord($dispatch) ? 'auto' : 'portable';
        local $native->{dispatch} = $dispatch;
        is $native->seal(@params, $plain), $sealed, "$path seal $name";
        is $native->open(@params, $sealed), $plain, "$path open $name";
    }
    return (@params, $sealed);
}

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
    my @args = check_record($v{$secret}, $seq, $v{$name}, $expected, "RFC 8448 $name");
    @valid = @args if $name eq 'server_data';
}

# Node.js AES-256-GCM records from t/record.t. The third record restarts
# at sequence zero with the next traffic secret.
my $secret = pack('C*', 0 .. 47);
my @records = qw(
    1703030018385606507a6cd292f896a0c5291e4646cd0e8fd351493b1b
    1703030018ed70009cab2f693e7bb0c57a4659c7559325dc97334cec59
    17030300185cf4daebe867fb6127c7f9a2295f907c8162f336ff3937da
);
for my $i (0 .. $#records) {
    $secret = expand_label($secret, 'traffic upd') if $i == 2;
    my @args = check_record($secret, $i % 2, pack('H*', $records[$i]), "payload\x17", "AES-256 $i");
    vec($args[0], 31, 8) ^= 1;
    eval { $native->open(@args) };
    like $@, qr/AES-GCM authentication failed/, 'check the second half of the AES-256 key';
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
for my $op (qw(open seal)) {
    my @input = @valid;
    $input[3] = $data if $op eq 'seal';
    for my $i (0 .. 2) {
        for my $delta (-1, 1) {
            my @args = @input;
            my $pair = $args[$i] . $args[$i + 1];
            my $n = length($args[$i]) + $delta;
            @args[$i, $i + 1] = (substr($pair, 0, $n), substr($pair, $n));
            ok !eval { $native->$op(@args); 1 }, "$op rejects field boundary $i shifted by $delta";
        }
    }
    ok !eval { $native->$op(@input[0 .. 2]); 1 }, "$op rejects a missing argument";
    ok !eval { $native->$op(@input, ''); 1 }, "$op rejects an extra argument";
    for my $n (0, 15, 17, 24, 31, 33) {
        ok !eval { $native->$op('k' x $n, @input[1 .. 3]); 1 }, "$op rejects a $n-byte key";
    }
    for my $i (0 .. 3) {
        my $characters = $input[$i];
        utf8::upgrade($characters);
        for my $bad (undef, [], $characters, "\x{100}" x length($input[$i])) {
            my @args = @input;
            $args[$i] = $bad;
            ok !eval { $native->$op(@args); 1 }, "$op requires bytes in field $i";
        }
    }
}
for my $n (0, 1, 15) {
    ok !eval { $native->open(@valid[0 .. 2], substr($valid[3], 0, $n)); 1 },
        "reject $n bytes without a complete tag";
}

# Compare against Perl across block and record boundaries, changing the
# key with the nonce held fixed. Include an authenticated empty string.
my $bytes = pack('C*', 0 .. 255) x 65;
for my $n (0, 1, 15, 16, 17, 63, 64, 65, 255, 256, 257, 4096, 16384, 16385, 16386) {
    my $plain = substr($bytes, 0, $n);
    my $nonce = pack('x8N', $n);
    my $header = pack('Cnn', 23, 0x0303, $n + 16);
    for my $key ("\0" x 16, "\xff" x 16, "\0" x 32, ("\0" x 16) . ("\xff" x 16)) {
        my $sealed = Perl::Pure::TLS::AESGCM::seal($key, $nonce, $header, $plain);
        my @args = ($key, $nonce, $header, $sealed);
        if ($n > 16385) {
            ok !eval { $native->seal($key, $nonce, $header, $plain); 1 }, 'reject oversized plaintext';
            ok !eval { $native->open(@args); 1 }, 'reject an authentic oversized record';
            next;
        }
        for my $dispatch (@dispatch) {
            my $path = ord($dispatch) ? 'auto' : 'portable';
            my $label = "$path AES-" . (8 * length($key));
            local $native->{dispatch} = $dispatch;
            my $result = $native->seal($key, $nonce, $header, $plain);
            ok defined($result) && !utf8::is_utf8($result) && $result eq $sealed,
                "$label seals $n bytes like Perl";
            my $got = $native->open(@args);
            ok defined($got) && !utf8::is_utf8($got) && $got eq $plain,
                "$label opens $n bytes sealed by Perl";
            my @bad = @args;
            vec($bad[3], $n, 8) ^= 1;
            eval { $native->open(@bad) };
            like $@, qr/AES-GCM authentication failed/, "$label rejects a bad tag for $n bytes";
        }
    }
}
done_testing;
