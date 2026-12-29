use v5.24;
use warnings;
use experimental qw(lexical_subs signatures);

package Perl::Pure::TLS::Parallel;

# Experimental Unix loopback benchmark only. Pre-fork before creating
# the fixture, sockets or TLS keys. Never use this in an application.
use Errno qw(EAGAIN EWOULDBLOCK EINTR);
use IO::Handle ();
use POSIX ();
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC);
use Socket qw(AF_UNIX SOCK_STREAM SOL_SOCKET SO_RCVBUF SO_SNDBUF);
use Scalar::Util qw(weaken);
use parent 'Perl::Pure::TLS';
use Perl::Pure::TLS::Record ();

my $owner = $$;
my (@fds, @pids, $workers, $tile, $large, $reader);
my ($batches, $bytes, $records, $fallbacks, $serial) = (0) x 5;
use constant READ_LIMIT => 4 * 1024 * 1024;
use constant RECORD_LIMIT => 4096;
use constant JOB_LIMIT => 4 * (16401 + 5);

my sub send_all ($fd, $s) {
    my $offset = 0;
    while ($offset < length $s) {
        my $n = syswrite($fd, $s, length($s) - $offset, $offset);
        next if !defined($n) && $! == EINTR;
        die "Worker write failed: $!" unless $n;
        $offset += $n;
    }
}

my sub recv_all ($fd, $n) {
    my $s = '';
    while (length($s) < $n) {
        my $got = sysread($fd, $s, $n - length($s), length($s));
        next if !defined($got) && $! == EINTR;
        die "Worker read failed: $!" unless $got;
    }
    return $s;
}

# A batch must contain authenticated application data only. Request a
# serial replay under the parent's live state on a control message.
my sub open_job ($r, $wire) {
    my $out = '';
    while (length $wire) {
        my $size = unpack('x3n', $wire);
        my ($used, $data) = $r->_open_batch($wire, $size);
        if ($used) {
            return $data if !length($out) && $used == length($wire);
            substr($wire, 0, $used, '');
            $out .= $data;
            next;
        }
        my $header = substr($wire, 0, 5, '');
        my ($type, $body) = $r->open($header, substr($wire, 0, $size, ''));
        die 'Process serially' unless $type == 23 && length $body;
        $out .= $body;
    }
    return $out;
}

# Replies contain a nonzero 32-bit length and authenticated application
# data, or a zero length to request a serial replay of the entire batch.
my sub child ($fd) {
    my $r;
    while (1) {
        my $cmd = recv_all($fd, 1);
        return if $cmd eq 'q';
        if ($cmd eq 'k') {
            $r = Perl::Pure::TLS::Record->new(recv_all($fd, 32));
            # Parallel dispatch is reserved for bulk traffic.
            Perl::Pure::TLS::AESGCM::GHASH::prefer_tables($r->{key});
            next;
        }
        if ($cmd eq 'x') {
            undef $r;
            next;
        }
        die 'Bad command' unless $cmd eq 'd' && $r;
        my ($hi, $seq, $size) = unpack 'N3', recv_all($fd, 12);
        die 'Bad batch' if $size > JOB_LIMIT;
        ($r->{high}, $r->{seq}) = ($hi, $seq);
        my $wire = recv_all($fd, $size);
        my $out = eval { open_job($r, $wire) } // '';
        send_all($fd, pack('N', length $out) . $out);
    }
}

my sub workers ($count) {
    die 'Need Unix fork and a single-threaded process'
        if $^O eq 'MSWin32' || threads->can('tid');
    local $SIG{PIPE} = 'IGNORE';
    for (1 .. $count) {
        socketpair(my $parent, my $child, AF_UNIX, SOCK_STREAM, 0) or die "socketpair: $!";
        # The default socketpair buffer on macOS can be smaller than
        # a single TLS record. Avoid stalling on a worker's first write.
        for my $fd ($parent, $child) {
            setsockopt($fd, SOL_SOCKET, $_, pack('i', 2 * JOB_LIMIT)) for SO_RCVBUF, SO_SNDBUF;
        }
        defined($parent->blocking(0)) or die "Nonblocking worker socket: $!";
        my $pid = fork // die "fork: $!";
        if (!$pid) {
            close $parent;
            close $_ for @fds;
            my $ok = eval { child($child); 1 };
            POSIX::_exit($ok ? 0 : 1);
        }
        close $child;
        push @fds, $parent;
        push @pids, $pid;
    }
}

# Close all transports together. Give the children one shared grace
# period, including on error, so no stalled worker can delay shutdown
# indefinitely. This single-threaded benchmark owns and reaps its pool.
my sub reap () {
    my $until = clock_gettime(CLOCK_MONOTONIC) + 0.25;
    while (@pids) {
        @pids = grep {
            my $done = waitpid($_, POSIX::WNOHANG());
            $done == 0 || ($done < 0 && $! == EINTR);
        } @pids;
        last if !@pids || clock_gettime(CLOCK_MONOTONIC) >= $until;
        select(undef, undef, undef, 0.005);
    }
}

my sub stop_workers () {
    local ($!, $@, $?);
    local $SIG{PIPE} = 'IGNORE';
    local $SIG{CHLD} = 'DEFAULT';
    for my $fd (@fds) {
        syswrite($fd, 'q');
        close $fd;
    }
    @fds = ();
    reap();
    return unless @pids;
    # Recheck ownership immediately before signalling. Never signal a
    # PID after waitpid has reaped it or reported that it is not ours.
    for my $pid (@pids) {
        kill 'KILL', $pid if waitpid($pid, POSIX::WNOHANG()) == 0;
    }
    reap();
    warn "Unreaped worker after shutdown\n" if @pids;
}

# When the reader is replaced (including KeyUpdate) or destroyed, drop
# all worker references to its state. Only one connection is active.
my $generation = 0;
sub Perl::Pure::TLS::Parallel::Epoch::DESTROY ($token) {
    local ($!, $@, $?);
    return if $$ != $owner || $$token != $generation;
    local $SIG{PIPE} = 'IGNORE';
    # A broken pipe must not leave the remaining workers holding this
    # epoch or allow a partially written command into the next epoch.
    eval { send_all($_, 'x') for @fds; 1 } or stop_workers();
}

my sub select_key ($r) {
    return if $reader && $reader == $r;
    my $id = ++$generation;
    $r->{parallel} = bless \$id, 'Perl::Pure::TLS::Parallel::Epoch';
    send_all($_, 'k' . $r->{secret}) for @fds;
    $reader = $r;
    weaken($reader);
}

# Keep at most one outstanding request per worker. Replies are assembled
# in wire order. No child can advance the parent's live sequence number.
my sub dispatch ($r, $buf, $bounds, $more) {
    my $deadline = clock_gettime(CLOCK_MONOTONIC) + 5;
    select_key($r);
    my (@parts, @task, @request, @minimum, @limit);
    my ($read, $write, $next, $pending, $retry) = ('', '', 0, 0, 0);
    # Usually one write suffices. Keep short writes in the same select
    # loop as partial replies, without delaying the other workers.
    my $send = sub ($fd) {
        my $id = fileno $fd;
        my $n = syswrite($fd, $request[$id]);
        if (defined($n) && $n == length($request[$id])) {
            undef $request[$id];
            vec($write, $id, 1) = 0;
            vec($read, $id, 1) = 1;
            return;
        }
        die "Worker write failed: $!" unless $n || (!defined($n)
            && ($! == EAGAIN || $! == EWOULDBLOCK || $! == EINTR));
        substr($request[$id], 0, $n, '') if $n;
        vec($write, $id, 1) = 1;
    };
    my $launch = sub ($fd) {
        my $id = fileno $fd;
        my $left = $bounds->$#* - $next;
        return if !$left || $retry;
        my $max = $bounds->[$next + 1] - $bounds->[$next] > 8192 ? $large : $tile;
        # Shrink jobs near the end to keep the fastest cores busy.
        my $group = $left >= $workers * $max ? $max
                  : $left >= $workers * 2 && $max >= 2 ? 2 : 1;
        my $start = $next;
        $next += $group;
        my $len = $bounds->[$next] - $bounds->[$start];
        $task[$id] = scalar @parts;
        push @parts, '';
        # Allow a four-byte length, excluding each record's header,
        # inner content type and tag. Each accepted record must contain
        # at least one application byte. Zero requests a serial replay.
        $minimum[$id] = $group;
        $limit[$id] = 4 + $len - 22 * $group;
        ++$pending;
        $request[$id] = pack('a1N3', 'd', $r->{high}, $r->{seq} + $start, $len)
            . substr($$buf, $bounds->[$start], $len);
        $send->($fd);
    };
    $launch->($_) for @fds;
    my $done = !$more;
    while ($pending) {
        if (!$done && !$retry && $bounds->$#* - $next < 3 * $tile * $workers) {
            my $old = $bounds->$#*;
            $done = 1 unless $more->();
            if ($bounds->$#* > $old) {
                for my $fd (@fds) {
                    my $id = fileno $fd;
                    $launch->($fd) unless vec($read, $id, 1) || vec($write, $id, 1);
                }
            }
        }
        my $remaining = $deadline - clock_gettime(CLOCK_MONOTONIC);
        die "Worker timed out\n" unless $remaining > 0;
        my ($ready, $writable) = ($read, $write);
        my $n = select($ready, $writable, undef, $remaining);
        next if $n < 0 && $! == EINTR;
        die "Worker select failed: $!" if $n < 0;
        die "Worker timed out\n" unless $n;
        for my $fd (@fds) {
            my $id = fileno $fd;
            $send->($fd) if vec($writable, $id, 1);
            next unless vec($ready, $id, 1);
            # One request per worker lets a single read collect both
            # header and payload. Never accept a partial frame.
            my $part = \$parts[$task[$id]];
            my $pos = length $$part;
            my $got = sysread($fd, $$part, $limit[$id] - $pos, $pos);
            next if !defined($got) && ($! == EAGAIN || $! == EWOULDBLOCK || $! == EINTR);
            die "Worker read failed: $!" unless $got;
            next if length($$part) < 4;
            my $len = unpack 'N', $$part;
            die 'Invalid worker response' if ($len && $len < $minimum[$id])
                || $len + 4 > $limit[$id] || length($$part) > $len + 4;
            next if length($$part) < $len + 4;
            substr($$part, 0, 4, '');
            $retry = 1 unless $len;
            vec($read, $id, 1) = 0;
            --$pending;
            $launch->($fd);
        }
    }
    return $retry ? undef : join('', @parts);
}

my sub parallel_feed ($self, $chunk, $fh) {
    my $r = $self->{reader};
    return $self->feed($chunk) unless $$ == $owner && $self->connected
        && !length($self->{fragment}) && $self->{idle} < 1024 && $r && $r->{suite}{id} == 0x1301
        && $r->{high} <= 0xffffffff && $r->{seq} < 0xffffffff - RECORD_LIMIT
        && length($chunk) >= 1024 && length($chunk) <= 1048576;
    # TLS::read has put this socket into nonblocking mode. Never wait
    # for more bytes to fill a job, and keep partial records buffered.
    my $wire = $self->{wire} . $chunk;
    return $self->feed($chunk) if utf8::is_utf8($wire);
    my @bounds = (0);
    my $pos = 0;
    my $bad = 0;
    my $scan = sub {
        while ($pos + 5 <= length $wire) {
            my ($type, $size) = unpack 'Cx2n', substr($wire, $pos, 5);
            if ($type != 23 || $size > 16401 || $size < 17 || @bounds > RECORD_LIMIT) {
                $bad = 1;
                last;
            }
            last if $pos + 5 + $size > length $wire;
            $pos += 5 + $size;
            push @bounds, $pos;
        }
    };
    my $more = sub {
        return 0 if $bad || length($wire) >= READ_LIMIT;
        my $room = READ_LIMIT - length($wire);
        $room = 262144 if $room > 262144;
        my $got = sysread($fh, $wire, $room, length($wire));
        return 0 if !defined($got) && ($! == EAGAIN || $! == EWOULDBLOCK || $! == EINTR);
        die "Read failed: $!" unless defined $got;
        $scan->();
        return $got;
    };
    $scan->();
    $more->() if $fh;
    if ($bad || $#bounds < 2) {
        ++$serial;
        return $self->feed(substr($wire, length($self->{wire})));
    }
    die "Worker pool unavailable" unless @fds;
    my $body;
    eval { $body = dispatch($r, \$wire, \@bounds, $fh ? $more : undef); 1 } or do {
        # A transport failure can leave outstanding replies. Never
        # let them enter the next connection or epoch.
        my $error = $@;
        stop_workers();
        die $error;
    };
    my $count = $#bounds;
    # On KeyUpdate, alert, empty plaintext or an authentication error
    # let the original engine process everything in order. Its live
    # state, including sequence numbers, has not been changed.
    if ($bad || !defined $body) {
        ++$fallbacks;
        return $self->feed(substr($wire, length($self->{wire})));
    }
    ++$batches;
    $records += $count;
    $bytes += length $body;
    $r->{seq} += $count;
    $self->{wire} = substr($wire, $pos);
    $self->{plaintext} .= $body;
    $self->{idle} = 0;
    return;
}

sub start ($class, $w = 8, $n = 4, $m = 4) {
    die "Expected 1 to 16 workers and job sizes of 1, 2 or 4"
        unless $w =~ /\A(?:[1-9]|1[0-6])\z/ && $n =~ /\A[124]\z/ && $m =~ /\A[124]\z/;
    die "Start workers in the process that loaded this module" if $$ != $owner;
    die "Workers already started" if defined $workers;
    ($workers, $tile, $large) = ($w, $n, $m);
    eval { workers($workers); 1 } or do {
        my $error = $@;
        stop_workers();
        die $error;
    };
}

sub _feed ($client, $chunk, $fh = undef) {
    local $SIG{PIPE} = 'IGNORE';
    eval { parallel_feed($client, $chunk, $fh); 1 } or do {
        my $error = $@;
        $client->%* = (state => 'failed', plaintext => '', outgoing => '');
        die $error;
    };
}

sub _read_chunk ($self) {
    my $client = $self->{client};
    return $self->SUPER::_read_chunk unless $client->connected && $client->{suite}{id} == 0x1301;
    die "Start workers before opening sockets" unless defined $workers && $$ == $owner;
    die "Worker pool unavailable" unless @fds;
    my $n = sysread($self->{fh}, my $bytes, 262144);
    return 0 if !defined($n) && ($! == EAGAIN || $! == EWOULDBLOCK || $! == EINTR);
    die "TLS read failed: $!" unless defined $n;
    die "Truncated TLS stream (missing close_notify)\n" unless $n;
    _feed($client, $bytes, $self->{fh});
    return 1;
}

END {
    local $?;
    if (defined $workers && $$ == $owner) {
        stop_workers();
        warn "AES with $workers workers, $tile/$large records per job, $batches batches, "
           . "$records records, $bytes bytes, $fallbacks serial replays, $serial small reads\n";
    }
}
1;
