//! Byte-oriented adapter for Perl::Standalone::Native. rustls owns all TLS state.
use rustls::{
    client::Resumption,
    crypto::aws_lc_rs::{cipher_suite::*, default_provider, kx_group},
    pki_types::{pem::PemObject, CertificateDer, ServerName},
    CertificateError, ClientConfig, ClientConnection, Error, RootCertStore,
};
use std::{
    cell::RefCell,
    collections::{btree_map::Entry, BTreeMap},
    io::{Read, Write},
    sync::Arc,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
type Id = [u8; 16];
const CHUNK: usize = 16384;

// No pointer crosses the bridge. An interpreter clone cannot access or free
// another thread's connections, even during destruction.
thread_local! {
    static CLIENTS: RefCell<BTreeMap<Id, ClientConnection>> = const { RefCell::new(BTreeMap::new()) };
}

fn startup() -> Result<()> {
    let sha256 = TLS13_AES_128_GCM_SHA256
        .tls13()
        .unwrap()
        .common
        .hash_provider;
    if sha256.hash(b"abc").as_ref()
        != [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ]
    {
        return Err("AWS-LC SHA-256 self-test failed".into());
    }
    default_provider()
        .secure_random
        .fill(&mut [0; 16])
        .map_err(|_| "AWS-LC random generation failed")?;
    Ok(())
}

fn connect(options: &[u8], pem: &[u8]) -> Result<(Id, ClientConnection)> {
    let (suite, host) = options.split_at_checked(2).ok_or("Missing TLS options")?;
    let server = ServerName::try_from(std::str::from_utf8(host)?.to_owned())?;
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(pem) {
        // Public bundles may include old roots that webpki cannot use.
        let _ = roots.add(cert?);
    }
    if roots.is_empty() {
        return Err("No supported trust anchors in CA bundle".into());
    }

    let mut provider = default_provider();
    let mut id = [0; 16];
    provider
        .secure_random
        .fill(&mut id)
        .map_err(|_| "AWS-LC random generation failed")?;
    provider.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
    provider.cipher_suites = vec![
        TLS13_AES_128_GCM_SHA256,
        TLS13_CHACHA20_POLY1305_SHA256,
        TLS13_AES_256_GCM_SHA384,
    ];
    // The loopback tests can narrow the offer to one supported suite.
    let only = u16::from_be_bytes(suite.try_into()?);
    if only != 0 {
        provider
            .cipher_suites
            .retain(|s| u16::from(s.suite()) == only);
    }
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = Resumption::disabled();
    Ok((id, ClientConnection::new(Arc::new(config), server)?))
}

fn tls_error(error: Error) -> Box<dyn std::error::Error> {
    match error {
        Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
        ) => "Certificate hostname mismatch".into(),
        Error::InvalidCertificate(CertificateError::UnknownIssuer) => {
            "Untrusted certificate or missing intermediate".into()
        }
        _ => error.into(),
    }
}

// Keep the input borrowed for one call only. Return the next offset so Perl
// can pass the same large scalar back without copying its unconsumed tail.
fn feed(c: &mut ClientConnection, wire: &[u8], offset: &[u8], out: &mut [u8]) -> Result<usize> {
    let start = u32::from_be_bytes(offset.try_into()?) as usize;
    let mut rest = wire.get(start..).ok_or("Invalid TLS offset")?;
    let mut used = 7;
    loop {
        let state = c.process_new_packets().map_err(tls_error)?;
        let n = state.plaintext_bytes_to_read().min(out.len() - used);
        if n != 0 {
            c.reader().read_exact(&mut out[used..used + n])?;
            used += n;
        }
        out[4] = (!c.is_handshaking()) as u8;
        out[5] = state.peer_has_closed() as u8;
        out[6] = (state.plaintext_bytes_to_read() > n) as u8;
        if rest.is_empty() || state.peer_has_closed() || used == out.len() {
            break;
        }
        if c.read_tls(&mut rest)? == 0 {
            return Err("TLS input made no progress".into());
        }
    }
    out[..4].copy_from_slice(&u32::try_from(wire.len() - rest.len())?.to_be_bytes());
    Ok(used)
}

fn dispatch(cmd: &[u8], data: &[u8], out: &mut [u8]) -> Result<usize> {
    let (&op, args) = cmd.split_first().ok_or("Missing TLS operation")?;
    if op == b'V' {
        startup()?;
        return Ok(0);
    }
    CLIENTS.with(|clients| {
        let mut clients = clients.try_borrow_mut()?;
        if op == b'N' {
            let (id, conn) = connect(args, data)?;
            let Entry::Vacant(slot) = clients.entry(id) else {
                return Err("Duplicate TLS handle".into());
            };
            slot.insert(conn);
            out[..id.len()].copy_from_slice(&id);
            return Ok(id.len());
        }
        let (id, extra) = args.split_at_checked(16).ok_or("Missing TLS handle")?;
        let id: &Id = id.try_into()?;
        let Entry::Occupied(mut slot) = clients.entry(*id) else {
            return Err("Invalid TLS handle".into());
        };
        if op == b'X' {
            slot.remove();
            return Ok(0);
        }
        let c = slot.get_mut();
        match op {
            b'F' => feed(c, data, extra, out),
            b'D' if c.wants_write() => Ok(c.write_tls(&mut &mut out[..CHUNK])?),
            b'D' => Ok(0),
            b'W' if !c.is_handshaking() && data.len() <= CHUNK => {
                c.writer().write_all(data)?;
                Ok(0)
            }
            b'C' => {
                c.send_close_notify();
                Ok(0)
            }
            b'S' if !c.is_handshaking() => {
                let suite = c.negotiated_cipher_suite().ok_or("Missing cipher suite")?;
                let group = c
                    .negotiated_key_exchange_group()
                    .ok_or("Missing key exchange group")?;
                out[..2].copy_from_slice(&u16::from(suite.suite()).to_be_bytes());
                out[2..4].copy_from_slice(&u16::from(group.name()).to_be_bytes());
                Ok(4)
            }
            _ => Err("Invalid TLS operation".into()),
        }
    })
}

/// Entry point for the two-input byte bridge. A leading zero indicates
/// success. On error only the diagnostic is returned, never partial plaintext.
///
/// # Safety
/// Inputs must be readable for the supplied lengths and output must be a
/// disjoint writable buffer of at least capacity bytes, all live for this call.
#[no_mangle]
pub unsafe extern "C" fn pptls_v1(
    command: *const u8,
    len: usize,
    data: *const u8,
    size: usize,
    output: *mut u8,
    capacity: usize,
) -> usize {
    if command.is_null()
        || len == 0
        || len > 512
        || (size > 0 && data.is_null())
        || size > u32::MAX as usize
        || output.is_null()
        || capacity < CHUNK + 8
    {
        return usize::MAX;
    }
    let command = unsafe { std::slice::from_raw_parts(command, len) };
    let data = if size == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(data, size) }
    };
    // The bridge provides uninitialized stack storage. Initialize it before
    // creating a Rust slice. Limit writes even if a later bridge grows.
    unsafe { output.write_bytes(0, CHUNK + 8) };
    let out = unsafe { std::slice::from_raw_parts_mut(output, CHUNK + 8) };
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        match dispatch(command, data, &mut out[1..]) {
            Ok(n) => n + 1,
            Err(error) => {
                out[0] = 1;
                let message = error.to_string();
                let n = message.len().min(CHUNK);
                out[1..1 + n].copy_from_slice(&message.as_bytes()[..n]);
                n + 1
            }
        }
    }))
    .unwrap_or(usize::MAX)
}
