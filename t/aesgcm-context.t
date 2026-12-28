use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

use Test::More;
use Scalar::Util qw(weaken);
use Digest::SHA qw(sha256_hex);
use Perl::Pure::TLS::AESGCM;
use Perl::Pure::TLS::Record;

# With the all-zero key, the first SubBytes sees all 256 inputs. Node.js
# crypto.createCipheriv('aes-128-ecb') with padding disabled gives this digest.
my $blocks = Perl::Pure::TLS::AESGCM::encrypt_blocks("\0" x 16, pack('C*', 0 .. 255));
is sha256_hex($blocks), '89268854246cedbb002be2f9bf8cf3ee4f93e0c9245dbfa2b84006a219a9e27e',
    'exercise all S-box inputs in the first round';

# SHA-256 of the ciphertext and tag from Node.js crypto.createCipheriv.
# Reuse each key across changing lengths, including a short record after
# the longest possible input. The nonce includes both lengths.
my $bytes = pack('C*', 0 .. 255) x 256;
my $aes = 'Perl::Pure::TLS::AESGCM';
for my $bad (undef, [], 'k' x 15, 'k' x 24, "\x{100}" x 16) {
    eval { $aes->new($bad) };
    like $@, qr/AES-GCM requires/, 'reject invalid context key';
}
my ($writer, $reader) = map { $aes->new(substr($bytes, 0, 16)) } 1 .. 2;
my @valid;
for my $case (
    [    0,     0, '732f61d7461aa19211482e99e17beac0d2783b565348076bd23410d2ca88cb5a'],
    [    1,     1, '31ccecf1465935b199efa447a47a0875d7694df190f43adf3b079d6c2378d0b4'],
    [   17,    15, '35fe6b51fea29f16893410cdabccf575085cc1f8daf2937e7335b7b143ce592b'],
    [   15,    16, '3d46adc9d78a6c87e9ea66706c27402913820b27fd864e2588ade690a0331c94'],
    [   16,    17, '2d07af817a0c57d35fe2e7afdd4519ed1853c1a77c797339bc12bc40c6901f56'],
    [    5,   257, 'a8467ec4ea4ffb0324434d4a830007d0ec86d6dc4bc0b24abc968c0a71b0aefb'],
    [    5,   353, 'cb28de9fe89e1624c6eca34bf3a8df04894737ab15c067c90dc01c50993b2786'],
    [    5,   512, 'bf24d2d6980474a015a13dd5db284a35ce2e6134db78fe3687097ea831d92ae6'],
    [    5,  1024, 'a45f3f10f909ab6192b63fa6987ec39b53a100c4b7367bcc126cd039e797cf2a'],
    [    5,  1025, '4acff1f3e7c8d213b4df700c568807c8089705a188d2ca56a34a44e9bc5e27e4'],
    [    5,  2049, 'a6519418b65e6438a2934e740013c23e2f06d37e39cb8f5afbc4aca898075590'],
    [    5,  4096, 'fc3ef117d4ca2442fd52e4de26ad146c0f6b2fc20260aaf16ae9e49e9c075f7e'],
    [    5,  4097, '0a2703a58351a9e0348e89589f2bca7e3462b8e93b1ca4dce1eb8825973c8790'],
    [    5,  4095, '03153b2eb00abdb5c8b9c4b463988d09ef3eabadecfdb22ebc5569506578ee40'],
    [    5,  8193, 'bd22786022b4e87a3a907ea038cc8534a4c2807f88b5cfbdec81886b2c0d177c'],
    [    5, 16385, 'f7e1082c1dba78df9007600fb7ab107da043dd53a0bc6493e00dd1197a463f27'],
    # A five-byte header and the length field add 32 bytes. Check
    # both sides of the 16th and 64th 129-byte chunks and the
    # 520-block table limit after warming the largest table.
    [    5,  2032, '1876d8fe9b16d4c36bde8980cefbc7d6428ebbb1f506a3a8e97ff2de5048711d'],
    [    5,  2033, 'b423e6a090d93666671ec496f2922693a4b5c5ae8da8fb901fb582d56d7c25fd'],
    [    5,  8224, 'd885a59b2ef5defcabab99f3216559e0e15e0bde4f9f18f61c56b57cfc98775d'],
    [    5,  8225, 'cadfde2c543a6436045db00f3fe6974978f634b0a661af99f4336fb8e31b11f7'],
    [    5,  8288, '82de4d5e0a649c92272847c07057cc964b1ec2728b10d54ac638ae7ea6bd2dc9'],
    [    5,  8289, '807660d5490509ff8247dcec3ddec37f612c09ed3ec1eee234de8740d8722cee'],
    [   21,  4097, 'c5c627494b5cd336a1c14bed99c442222c3eec6e25fea09b40a3b39b13fb8a28'],
    [    5, 16384, 'a06ad0756c7dc95c16314ca96b6ef8440213e22786bc79bd897bf51461e8e940'],
    [65535, 16624, 'b5fbf8d0dd5e8a8739b0bb4f8823b1dd01b3dab0cd87a6e62f883c2356ed6b3c'],
    [    5,    65, 'ea5298d8fda11a87dcdc1cb0f4af482e7422e777bcefd5ddab3358b39043c191'],
) {
    my ($a, $n, $digest) = $case->@*;
    my $iv = pack 'N3', 0xa5cc127f, $a, $n;
    my $aad = substr($bytes, 0, $a);
    my $plain = substr($bytes, 0, $n);
    my $sealed = $writer->seal($iv, $aad, $plain);
    is sha256_hex($sealed), $digest, "AES-128 seal with $a AAD and $n data bytes";
    ok $reader->open($iv, $aad, $sealed) eq $plain, "AES-128 open with $a AAD and $n data bytes";
    @valid = ($iv, $aad, $sealed) if $n == 16385;
}

for my $case (
    [0, 0, 'nonce'], [1, 4, 'AAD'], [2, 0, 'first data byte'], [2, 16384, 'last data byte'],
    [2, 16385, 'first tag byte'], [2, 16400, 'last tag byte'],
) {
    my ($field, $offset, $name) = $case->@*;
    my @args = @valid;
    vec($args[$field], $offset, 8) ^= 1;
    my $returned = eval { $reader->open(@args) };
    like $@, qr/authentication failed/, "reject changed $name";
    is $returned, undef, 'no plaintext released';
}
ok $reader->open(@valid) eq substr($bytes, 0, 16385), 'no stale state after a rejected input';

my $ctx = $aes->new(substr($bytes, 0, 32));
my @params = (pack('N3', 0xa5cc127f, 5, 4097), substr($bytes, 0, 5));
my $data = substr($bytes, 0, 4097);
my $sealed = $ctx->seal(@params, $data);
is sha256_hex($sealed), '33ba3be45b320a4926e0547ea03d835364175e823174fc80081f28b7ac30debc',
    'AES-256 seal with a context';
ok $ctx->open(@params, $sealed) eq $data, 'AES-256 open with a context';

# Node.js createHmac and createCipheriv, including the TLS header in the
# digest. Repeating the same sequence after KeyUpdate must use new keys.
my ($in, $out) = map { Perl::Pure::TLS::Record->new(substr($bytes, 0, 32)) } 1 .. 2;
my @records = (
    [ 4096, '37f3d2a79ee0932c16e5b35f794d183391f79bab264efd73ba765223ca485791'],
    [16384, '3465af76f86d07b318e441f0dbb1650daa8cb98659a9130706e67b9a630e8803'],
    [ 4096, '0d6ca38e8b3c48172be6576df522148a1dd5204caca7ccca6c34ec01a45aa3ea'],
    [ 4096, 'd5adcc68d77996264066d39b773f0712d0b95000224b6efdd6bb1419affa8fe6'],
    [ 4096, 'f198d2cbb510b3369db08e5f955fccb4f4496cfafc852247b177403245f1e5eb'],
    [16384, 'dd019359028bfef85068a391ae5b69485095b4451beefa4715fc3e34852908d1'],
    [ 4096, 'dbc217d9b1431d6df2cfe965ccdf1a3ec655cfc11bf2145c2175bb3ac8c732c6'],
    [ 4096, '5ffce9170be0b4d9fc9fc49677a092901288bc4190bc840e01d493229cf1ba12'],
);
my $first;
for my $i (0 .. $#records) {
    if ($i == 4) {
        eval { $in->update->open(substr($first, 0, 5), substr($first, 5)) };
        like $@, qr/authentication failed/, 'reject old sequence zero under the next key';
        my ($old_in, $old_out) = ($in->{key}, $out->{key});
        weaken($old_in);
        weaken($old_out);
        ($in, $out) = ($in->update, $out->update);
        ok !defined($old_in) && !defined($old_out), 'release both AES contexts on KeyUpdate';
    }
    my ($n, $digest) = $records[$i]->@*;
    my $plain = substr($bytes, 0, $n);
    my $wire = $out->seal(23, $plain);
    $first //= $wire;
    is sha256_hex($wire), $digest, "AES-128 record $i with $n data bytes";
    my ($type, $got) = $in->open(substr($wire, 0, 5), substr($wire, 5));
    ok $type == 23 && $got eq $plain, "read AES-128 record $i";
}
done_testing;
