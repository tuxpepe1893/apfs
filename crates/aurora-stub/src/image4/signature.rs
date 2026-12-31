// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Check the IM4M body with the public key in a single embedded X.509
//! certificate. An optional external certificate pin binds the key used.
//! The pinned T8103 profile additionally verifies the issuer signature and
//! the constraints of one specific signing certificate. This is neither a
//! general X.509 validator nor an implementation of Apple boot policy.
#[path = "t8103.rs"]
mod t8103;
use super::{OCTET_STRING, SEQUENCE, SET, UNIVERSAL, tagged_sequence, uint, whole};
use crate::error::{Result, refuse};
use crate::hash::sha256;
pub(crate) use t8103::is_pinned;

/// Only the version-zero, one-certificate layout observed on J313 is supported.
pub(crate) fn check(ticket: &[u8], expected: Option<&[u8; 32]>) -> Result<[u8; 32]> {
    if ticket.len() > 1 << 20 {
        refuse!("oversized signed ticket");
    }
    let parts = tagged_sequence(ticket, b"IM4M")?;
    let [_, version, body, sig, chain] = parts.as_slice() else {
        refuse!("expected an IM4M body, signature and certificate");
    };
    if uint(version)? != 0
        || body.class != UNIVERSAL
        || !body.constructed
        || body.tag != SET
        || body.value.is_empty()
        || sig.class != UNIVERSAL
        || sig.constructed
        || sig.tag != OCTET_STRING
        || sig.value.len() != 512
        || chain.class != UNIVERSAL
        || !chain.constructed
        || chain.tag != SEQUENCE
    {
        refuse!("unsupported signed IM4M layout");
    }
    let cert = whole(chain.value)?;
    if cert.class != UNIVERSAL
        || cert.tag != SEQUENCE
        || !cert.constructed
        || cert.raw.len() > 16384
    {
        refuse!("expected one DER manifest signing certificate");
    }
    let fingerprint = sha256(cert.raw);
    if expected.is_some_and(|pin| pin != &fingerprint) {
        refuse!("IM4M signing certificate does not match --signer-sha256");
    }
    if is_pinned(&fingerprint) {
        t8103::verify_signer(cert.raw)?;
    }
    verify(Key::Certificate(cert.raw), body.raw, sig.value)?;
    if is_pinned(&fingerprint) {
        t8103::check_constraints(&super::Manifest::parse(ticket)?)?;
    }
    Ok(fingerprint)
}

enum Key<'a> {
    Certificate(&'a [u8]),
    AppleG2,
}

#[cfg(not(target_os = "linux"))]
fn verify(_: Key<'_>, _: &[u8], _: &[u8]) -> Result<()> {
    refuse!("IM4M signature checking requires Linux");
}

#[cfg(target_os = "linux")]
fn verify(source: Key<'_>, body: &[u8], signature: &[u8]) -> Result<()> {
    use std::fs::File;
    use std::io::{Seek, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    // Do not put ticket fields in filenames, process arguments or on disk.
    fn input(bytes: &[u8]) -> Result<File> {
        // SAFETY: the name is a fixed NUL-terminated literal. A successful
        // memfd_create gives us a new owned descriptor.
        let fd = unsafe {
            libc::memfd_create(
                c"im4m".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: this is the only owner of the successful descriptor.
        let mut f = unsafe { File::from_raw_fd(fd) };
        if fd < 3 {
            refuse!("expected open standard descriptors");
        }
        f.write_all(bytes)?;
        f.rewind()?;
        let seals =
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
        // SAFETY: fd is live and F_ADD_SEALS takes an integer bitmask.
        if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(f)
    }
    fn openssl() -> Command {
        let mut cmd = Command::new("/usr/bin/openssl");
        cmd.env_clear().stderr(Stdio::null());
        cmd
    }
    let key = match source {
        Key::Certificate(cert) => {
            let public = openssl()
                .args(["x509", "-inform", "DER", "-pubkey", "-noout"])
                .stdin(input(cert)?)
                .output()?;
            if !public.status.success() || !public.stdout.starts_with(b"-----BEGIN PUBLIC KEY-----")
            {
                refuse!("invalid IM4M signing certificate");
            }
            input(&public.stdout)?
        }
        Key::AppleG2 => input(include_bytes!("apple-secure-boot-g2.pub"))?,
    };
    let sig = input(signature)?;
    let fds = [key.as_raw_fd(), sig.as_raw_fd()];
    let mut cmd = openssl();
    cmd.args([
        "dgst",
        "-sha384",
        "-verify",
        &format!("/proc/self/fd/{}", fds[0]),
        "-signature",
        &format!("/proc/self/fd/{}", fds[1]),
    ])
    .stdin(input(body)?)
    .stdout(Stdio::null());
    // SAFETY: only async-signal-safe fcntl and errno access in the forked
    // child. Keep these two sealed descriptors open exclusively for dgst.
    unsafe {
        cmd.pre_exec(move || {
            for fd in fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    if !cmd.status()?.success() {
        match source {
            Key::AppleG2 => {
                refuse!("T8103 signing certificate issuer signature verification failed")
            }
            Key::Certificate(_) => refuse!("IM4M body signature verification failed"),
        }
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::image4::children;
    use std::process::Command;

    #[test]
    fn checks_a_real_sha384_signature_and_refuses_modified_bytes() {
        // A disposable self-signed test certificate supplies a signed test
        // message and public key. No Mac, ticket, saved key or network needed.
        let result = Command::new("/usr/bin/openssl")
            .args([
                "req",
                "-config",
                "/dev/null",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                "/dev/null",
                "-x509",
                "-sha384",
                "-days",
                "1",
                "-subj",
                "/CN=sysfw-unit",
                "-outform",
                "DER",
            ])
            .env_clear()
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let cert = result.stdout;
        let fields = children(whole(&cert).unwrap().value).unwrap();
        let [body, _, signature] = fields.as_slice() else {
            panic!("missing X.509 fields")
        };
        assert_eq!(signature.value[0], 0);
        let mut sig = signature.value[1..].to_vec();
        verify(Key::Certificate(&cert), body.raw, &sig).unwrap();
        assert!(verify(Key::Certificate(&cert), &body.raw[1..], &sig).is_err());
        assert!(verify(Key::AppleG2, body.raw, &sig).is_err());
        sig[0] ^= 1;
        assert!(verify(Key::Certificate(&cert), body.raw, &sig).is_err());
        assert!(verify(Key::Certificate(&[]), body.raw, &sig).is_err());
    }
}
