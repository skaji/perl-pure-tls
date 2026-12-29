use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);
use experimental qw(bitwise);

use Test::More;
use Digest::SHA ();
use Perl::Standalone::TLS::KeySchedule qw(expand_label);
use Perl::Standalone::TLS::Native ();
use lib 't/lib';
use Trace;

my $native = Perl::Standalone::TLS::Native->instance;
# Always exercise portable AES. Allow optional instructions only when
# the runtime selected them on this host.
my @dispatch = ("\0");
push @dispatch, $native->{dispatch} if ord($native->{dispatch});

# RFC 8448 section 3. Include the inner content type and the five-byte
# outer record header in each known-answer test.
my %v = Trace::load();
my $data = pack('C*', 0 .. 49) . "\x17";
for my $case (
    ['s_hs', 0, 'encrypted_flight',   $v{flight} . "\x16"],
    ['c_hs', 0, 'encrypted_finished', "\x14\0\0\x20" . $v{client_finished} . "\x16"],
    ['s_ap', 0, 'encrypted_ticket',   $v{ticket} . "\x16"],
    ['s_ap', 1, 'server_data',        $data],
    ['c_ap', 0, 'client_data',        $data],
    ['s_ap', 2, 'server_close',       "\1\0\x15"],
    ['c_ap', 1, 'client_close',       "\1\0\x15"],
) {
    my ($secret, $seq, $name, $plain) = $case->@*;
    my $key = expand_label($v{$secret}, 'key', '', 16);
    my $nonce = expand_label($v{$secret}, 'iv', '', 12) ^. pack('x8N', $seq);
    my @params = ($key, $nonce, substr($v{$name}, 0, 5));
    my $sealed = substr($v{$name}, 5);
    for my $dispatch (@dispatch) {
        my $path = ord($dispatch) ? 'auto' : 'portable';
        local $native->{dispatch} = $dispatch;
        is $native->seal(@params, $plain), $sealed, "$path seal RFC 8448 $name";
        is $native->open(@params, $sealed), $plain, "$path open RFC 8448 $name";
    }
}

my $bytes = pack('C*', 0 .. 255) x 65;
my sub params ($key, $n) {
    return ($key, pack('N3', 0x01020304, 0x05060708, $n), pack('Cnn', 23, 0x0303, $n + 16));
}

my sub malformed ($seal, $open, $key, $sealed) {
    for my $op ($open, $seal) {
        my @args = (params($key, 17), $op eq $open ? $sealed : substr($bytes, 0, 17));
        ok !eval { $native->$op(@args[0 .. 2]); 1 }, "$op rejects a missing argument";
        ok !eval { $native->$op(@args, ''); 1 }, "$op rejects an extra argument";
        for my $n (0, 15, 17, 24, 31, 33, $op =~ /chacha/ ? 16 : ()) {
            eval { $native->$op('k' x $n, @args[1 .. 3]) };
            like $@, qr/Invalid .* key/, "$op rejects a $n-byte key";
        }
        # Move a byte between fields without changing the concatenation.
        # Each field's length must be checked before calling native code.
        for my $i (0 .. 2) {
            for my $delta (-1, 1) {
                my @shifted = @args;
                my $pair = $args[$i] . $args[$i + 1];
                my $n = length($args[$i]) + $delta;
                @shifted[$i, $i + 1] = (substr($pair, 0, $n), substr($pair, $n));
                eval { $native->$op(@shifted) };
                like $@, qr/nonce or header/, "$op rejects boundary $i shifted by $delta";
            }
        }
        for my $i (0 .. 3) {
            my $characters = $args[$i];
            utf8::upgrade($characters);
            for my $bad (undef, [], $characters, "\x{100}" x length($args[$i])) {
                local $args[$i] = $bad;
                eval { $native->$op(@args) };
                like $@, qr/requires byte strings/, "$op requires bytes in field $i";
            }
        }
        my $size = 16386 + ($op eq $open ? 16 : 0);
        eval { $native->$op(params($key, 16386), 'x' x $size) };
        like $@, qr/record size/, "$op rejects an oversized record";
    }
    for my $n (0, 1, 15) {
        eval { $native->$open(params($key, 17), substr($sealed, 0, $n)) };
        like $@, qr/record size/, "reject $n bytes without a complete tag";
    }
}

my sub corrupt ($open, $key, $sealed) {
    my $n = length($sealed) - 16;
    my @valid = (params($key, $n), $sealed);
    for my $case (
        [0, length($key) - 1, 'key'], [1, 11, 'nonce'], [2, 4, 'header'],
        [3, 0, 'first ciphertext byte'], [3, $n - 1, 'last ciphertext byte'],
        map { [3, $n + $_, "tag byte $_"] } 0 .. 15
    ) {
        my ($field, $offset, $name) = $case->@*;
        my @args = @valid;
        vec($args[$field], $offset, 8) ^= 1;
        my $got = eval { $native->$open(@args) };
        like $@, qr/authentication failed/, "reject changed $name";
        is $got, undef, 'no plaintext returned';
    }
    ok $native->$open(@valid) eq substr($bytes, 0, $n), 'valid record still opens';
}

# Node.js crypto.createCipheriv with a 16-byte tag. Each fixture holds
# the 17-byte case and SHA-256 of all ciphertexts and tags in order.
# Cover every short tail and both sides of each power of two through the
# largest TLSInnerPlaintext. No external provider is needed at test time.
my @sizes = (0 .. 33, map { my $n = 1 << $_; ($n - 1, $n, $n + 1) } 6 .. 14);
for my $case (
    ['AES-128-GCM', 16, 'seal', 'open', qw(
        f914b7e25be7a1dd4759427ea2bdbe30bbcce81fcedd8a7933ad2f0bf69b80cbd2
        03a1c8bfef0f28bb4e12e4ddc7bc66a38d474d4ea05c455a5605b9b2732990d7
    )],
    ['AES-256-GCM', 32, 'seal', 'open', qw(
        21e8c57b91621679f3b833deed5a8fa8c92ab01793707db92a776edf5ba1be7a2f
        ba05e5fcc2aa5b83e09e99d0356751f051e0a323f189af5831bae7e13c9af4a9
    )],
    ['ChaCha20-Poly1305', 32, 'chacha_seal', 'chacha_open', qw(
        ee91ecb5b7645ae833c2e91dbe59508c7a1e8e086da7d73947425894116e872e7f
        f06194cf55e0f26675e2ef2cfc973a070e5f94fa895e2cc227d0d70320b78260
    )],
) {
    my ($name, $size, $seal, $open, $hex, $expected) = $case->@*;
    my $key = substr($bytes, 0, $size);
    my $known = pack 'H*', $hex;
    subtest "$name input validation" => sub { malformed($seal, $open, $key, $known) };
    for my $dispatch ($seal eq 'seal' ? @dispatch : $native->{dispatch}) {
        local $native->{dispatch} = $dispatch;
        my $path = $seal eq 'seal' ? (ord($dispatch) ? 'auto' : 'portable') : 'native';
        subtest "$name $path" => sub {
            is $native->$open(params($key, 17), $known), substr($bytes, 0, 17), 'open Node.js vector';
            my $digest = Digest::SHA->new(256);
            for my $n (@sizes) {
                my @args = params($key, $n);
                my $plain = substr($bytes, 0, $n);
                my $sealed = $native->$seal(@args, $plain);
                is $sealed, $known, 'seal Node.js vector' if $n == 17;
                $digest->add($sealed);
                my $got = $native->$open(@args, $sealed);
                ok defined($got) && !utf8::is_utf8($got) && $got eq $plain && !utf8::is_utf8($sealed),
                    "seal and open $n bytes";
                corrupt($open, $key, $sealed) if $n == 16385;
                vec($sealed, $n, 8) ^= 1;
                eval { $native->$open(@args, $sealed) };
                like $@, qr/authentication failed/, "reject a bad tag for $n bytes";
            }
            is $digest->hexdigest, $expected, 'all ciphertexts and tags match Node.js';
        };
    }
}
done_testing;
