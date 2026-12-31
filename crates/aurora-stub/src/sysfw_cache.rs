// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Private, resumable cache for full macOS restore images.
//!
//! Apple's FirmwareSHA1 is a transport checksum. Neither it, an optional
//! independent SHA-256 pin, nor a matching BuildManifest authorizes installation.

use crate::error::{Error, Result, refuse};
use crate::hash::{Sha256, hex, parse_hex, sha256};
use crate::sysfw_catalog::{Release, validate_url};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MAX_IPSW: u64 = 64 << 30;
const RESERVE: u64 = 64 << 20;

#[derive(Debug)]
pub struct CachedIpsw {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub reused: bool,
    pub resumed_from: u64,
}

/// Invoke `validate` with a path to the open image descriptor before it is
/// published. A cache hit must pass the same checksum and manifest checks.
pub fn download(
    dir: &Path,
    release: &Release,
    expected_sha256: Option<&str>,
    offline: bool,
    validate: impl FnOnce(&Path) -> Result<()>,
) -> Result<CachedIpsw> {
    download_with(&Curl, dir, release, expected_sha256, offline, validate)
}

// A concurrent fork can hold a reference to the locked open file
// description until exec. Release the lock explicitly on every return so
// an immediate retry never depends on the child being scheduled.
struct CacheLock<'a>(&'a File);
impl Drop for CacheLock<'_> {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn download_with(
    client: &impl Transport,
    dir: &Path,
    release: &Release,
    expected_sha256: Option<&str>,
    offline: bool,
    validate: impl FnOnce(&Path) -> Result<()>,
) -> Result<CachedIpsw> {
    validate_url(&release.url)?;
    let checksum = parse_hex::<20>(&release.sha1)
        .ok_or_else(|| Error::Refused("missing or malformed catalog FirmwareSHA1".into()))?;
    let pin = expected_sha256
        .map(|s| {
            parse_hex::<32>(s).ok_or_else(|| Error::Usage("--sha256 requires 64 hex digits".into()))
        })
        .transpose()?;

    if !offline {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let lock = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)?;
    let meta = lock.metadata()?;
    // SAFETY: geteuid takes no arguments and returns the effective user ID.
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        refuse!(
            "{} must be a private cache directory owned by the current user (0700)",
            dir.display()
        );
    }
    lock.try_lock()
        .map_err(|e| Error::Refused(format!("cannot lock IPSW cache {}: {e}", dir.display())))?;

    let _guard = CacheLock(&lock);

    // Linux procfs anchors each access to the locked directory. Darwin
    // exposes descriptors as /dev/fd/N but cannot resolve children under them.
    #[cfg(target_os = "linux")]
    let root = fd_path(&lock);
    #[cfg(not(target_os = "linux"))]
    let root = dir.to_path_buf();
    let key = hex(&sha256(
        format!("{}\n{}", release.url, hex(&checksum)).as_bytes(),
    ));
    let name = format!("{key}.ipsw");
    let dest = root.join(&name);
    let path = dir.join(&name);
    let (mut file, pending, resumed_from) = if let Some(file) = open_file(&dest, false)? {
        (file, None, 0)
    } else {
        if offline {
            refuse!(
                "no complete cached IPSW for build {} in offline mode",
                release.build
            );
        }
        let (file, part, offset) = receive(client, &release.url, &root, &lock, &key)?;
        (file, Some(part), offset)
    };

    let original = file.metadata()?;
    let size = original.len();
    if !(1..=MAX_IPSW).contains(&size) {
        refuse!("invalid cached IPSW length {size}");
    }
    let entry = pending.as_deref().unwrap_or(&dest);
    file.rewind()?;
    let (sha1, hash) = digests(&mut file, size)?;
    ensure_unchanged(&file, entry, &original)?;
    if sha1 != checksum {
        if let Some(part) = &pending {
            // A bad prefix would otherwise poison every subsequent resume.
            fs::remove_file(part)?;
        } else {
            refuse!(
                "IPSW checksum mismatch for cached build {} at {}. Move the file aside and retry the download",
                release.build,
                path.display()
            );
        }
        refuse!(
            "IPSW checksum differs from the selected catalog for build {}",
            release.build
        );
    }
    if pin.is_some_and(|expected| expected != hash) {
        refuse!("IPSW does not match the supplied SHA-256 pin");
    }
    // /dev/fd on Darwin shares the descriptor's position.
    file.rewind()?;
    validate(&fd_path(&file))?;
    ensure_unchanged(&file, entry, &original)?;
    if let Some(part) = &pending {
        crate::journal::archive_exclusive(part, &dest)?;
        lock.sync_all()?;
    }
    Ok(CachedIpsw {
        path,
        size,
        sha256: hex(&hash),
        reused: pending.is_none(),
        resumed_from,
    })
}

/// Read the persisted bytes once, feeding the same slices to each digest.
/// A Unix socket suppresses SIGPIPE if OpenSSL exits before consuming stdin.
fn digests(input: &mut impl Read, size: u64) -> Result<([u8; 20], [u8; 32])> {
    let (mut writer, reader) = UnixStream::pair()?;
    let child = Command::new("/usr/bin/openssl")
        .env_clear()
        .args(["dgst", "-sha1", "-binary"])
        .stdin(Stdio::from(OwnedFd::from(reader)))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            Error::Refused(format!(
                "cannot run /usr/bin/openssl for IPSW verification: {e}"
            ))
        })?;
    let hash = (|| {
        let mut hasher = Sha256::new();
        let mut buf = vec![0; 256 << 10];
        let mut left = size;
        while left != 0 {
            let n = left.min(buf.len() as u64) as usize;
            if let Err(error) = input.read_exact(&mut buf[..n]) {
                if error.kind() == io::ErrorKind::UnexpectedEof {
                    refuse!("IPSW shortened during checksum verification");
                }
                return Err(error.into());
            }
            writer.write_all(&buf[..n])?;
            hasher.update(&buf[..n]);
            left -= n as u64;
        }
        if input.read(&mut buf[..1])? != 0 {
            refuse!("IPSW grew during checksum verification");
        }
        Ok(hasher.finish())
    })();
    // Always close stdin and reap the child, including on a read or write error.
    drop(writer);
    let digest = child.wait_with_output()?;
    if !digest.status.success() {
        refuse!("OpenSSL could not calculate the IPSW transport checksum");
    }
    let sha1 = digest
        .stdout
        .try_into()
        .map_err(|_| Error::Refused("invalid OpenSSL SHA-1 output length".into()))?;
    Ok((sha1, hash?))
}

fn ensure_unchanged(file: &File, path: &Path, original: &fs::Metadata) -> Result<()> {
    if stamp(original) != stamp(&file.metadata()?)
        || stamp(original) != stamp(&fs::symlink_metadata(path)?)
    {
        refuse!("IPSW cache entry changed during validation");
    }
    Ok(())
}

fn receive(
    client: &impl Transport,
    url: &str,
    root: &Path,
    lock: &File,
    key: &str,
) -> Result<(File, PathBuf, u64)> {
    let entity = client.request(url, &["--head"], |input| headers(input, None))?;
    let id = hex(&sha256(
        format!("{}\n{}", entity.etag, entity.size).as_bytes(),
    ));
    let part = root.join(format!("{key}.{id}.part"));
    let mut existing = open_file(&part, true)?;
    let offset = match &mut existing {
        Some(file) => file.seek(SeekFrom::End(0))?,
        None => 0,
    };
    if offset > entity.size {
        refuse!("cached IPSW partial is larger than the advertised image");
    }
    let remaining = entity.size - offset;
    if remaining != 0 {
        check_space(lock, remaining)?;
    }
    let mut file = match existing {
        Some(file) => file,
        None => OpenOptions::new()
            .create_new(true)
            .mode(0o600)
            .read(true)
            .write(true)
            .open(&part)?,
    };
    if remaining != 0 {
        let limit = remaining.to_string();
        let condition = format!("If-Match: {}", entity.etag);
        let range = format!("{offset}-");
        let mut args: Vec<&str> = vec![
            "--include",
            "--max-filesize",
            &limit,
            "--header",
            &condition,
        ];
        if offset > 0 {
            args.extend(["--range", range.as_str()]);
        }
        let transfer = client.request(url, &args, |input| {
            headers(input, Some((&entity, offset)))?;
            let received = io::copy(&mut Read::take(&mut *input, remaining), &mut file)?;
            if received != remaining || !input.fill_buf()?.is_empty() {
                refuse!("IPSW response length differs from the requested range");
            }
            Ok(())
        });
        if let Err(error) = transfer {
            // Only keep an interrupted prefix. A failed transfer with an
            // apparently complete body must not be promoted on retry.
            if file.metadata()?.len() >= entity.size {
                file.set_len(offset)?;
            }
            return Err(error);
        }
    }
    if file.metadata()?.len() != entity.size {
        refuse!("downloaded IPSW length differs from the advertised size");
    }
    file.sync_all()?;
    Ok((file, part, offset))
}

fn fd_path(file: &File) -> PathBuf {
    let base = if cfg!(target_os = "linux") {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    Path::new(base).join(file.as_raw_fd().to_string())
}

fn stamp(m: &fs::Metadata) -> (u64, u64, u64, i64, i64, u64) {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.ctime(),
        m.ctime_nsec(),
        m.nlink(),
    )
}

fn open_file(path: &Path, writable: bool) -> Result<Option<File>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    // SAFETY: geteuid has no preconditions.
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
    {
        refuse!("IPSW cache entries must be private, singly linked regular files");
    }
    let file = OpenOptions::new()
        .read(true)
        .write(writable)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let opened = file.metadata()?;
    if stamp(&opened) != stamp(&meta) {
        refuse!("IPSW cache entry changed during open");
    }
    Ok(Some(file))
}

fn check_space(dir: &File, bytes: u64) -> Result<()> {
    let mut stat = std::mem::MaybeUninit::uninit();
    // SAFETY: the directory fd is held open, stat is writable and read only on success.
    if unsafe { libc::fstatvfs(dir.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: fstatvfs initialized stat on success.
    let stat = unsafe { stat.assume_init() };
    #[allow(clippy::unnecessary_cast)] // statvfs field widths vary by platform.
    let free = (stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64);
    if free < bytes + RESERVE {
        refuse!(
            "insufficient IPSW cache space ({free} bytes free, {} required)",
            bytes + RESERVE
        );
    }
    Ok(())
}

struct Entity {
    size: u64,
    etag: String,
}

/// Inspect the response before appending a single byte. A server ignoring
/// Range, changing the entity or redirecting must leave the old prefix alone.
fn headers(input: &mut dyn BufRead, expected: Option<(&Entity, u64)>) -> Result<Entity> {
    let mut bounded = Read::take(input, 64 * 1024);
    let mut block = String::new();
    loop {
        let start = block.len();
        if bounded.read_line(&mut block)? == 0 {
            refuse!("incomplete or oversized IPSW response headers");
        }
        if matches!(&block[start..], "\r\n" | "\n") {
            break;
        }
    }
    let mut lines = block.trim_end().lines();
    let status = lines.next().unwrap_or_default();
    let partial = expected.is_some_and(|(_, offset)| offset > 0);
    let code = if partial { "206" } else { "200" };
    if !status.starts_with("HTTP/") || status.split_ascii_whitespace().nth(1) != Some(code) {
        refuse!("expected HTTP {code} for IPSW response");
    }
    let field = |name: &str| -> Result<Option<&str>> {
        let mut values = lines.clone().filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        });
        let value = values.next();
        if values.next().is_some() {
            refuse!("duplicate IPSW header {name}");
        }
        Ok(value)
    };
    let Some(size) = field("Content-Length")?.and_then(|v| v.parse::<u64>().ok()) else {
        refuse!("invalid IPSW Content-Length");
    };
    if !(1..=MAX_IPSW).contains(&size)
        || field("Transfer-Encoding")?.is_some()
        || field("Content-Encoding")?.is_some_and(|v| !v.eq_ignore_ascii_case("identity"))
    {
        refuse!("unsupported IPSW length or encoding");
    }
    let etag = field("ETag")?.unwrap_or_default();
    if etag.len() < 3
        || etag.len() > 256
        || !etag.starts_with('"')
        || !etag.ends_with('"')
        || !etag[1..etag.len() - 1]
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'"')
    {
        refuse!("IPSW server must supply a strong ETag");
    }
    let range = field("Content-Range")?;
    if !partial && range.is_some() {
        refuse!("unexpected partial IPSW response");
    }
    if let Some((entity, offset)) = expected {
        if etag != entity.etag || size != entity.size - offset {
            refuse!("IPSW entity changed during download");
        }
        if partial
            && range != Some(format!("bytes {offset}-{}/{}", entity.size - 1, entity.size).as_str())
        {
            refuse!("IPSW server returned the wrong byte range");
        }
    }
    Ok(Entity {
        size,
        etag: etag.to_owned(),
    })
}

trait Transport {
    fn request<T>(
        &self,
        url: &str,
        args: &[&str],
        read: impl FnOnce(&mut dyn BufRead) -> Result<T>,
    ) -> Result<T>;
}

struct Curl;
impl Transport for Curl {
    fn request<T>(
        &self,
        url: &str,
        args: &[&str],
        read: impl FnOnce(&mut dyn BufRead) -> Result<T>,
    ) -> Result<T> {
        // Ignore .curlrc, disallow URL globbing and never follow a redirect.
        let mut child = Command::new("curl")
            .args([
                "-q",
                "--silent",
                "--fail",
                "--globoff",
                "--proto",
                "=https",
                "--suppress-connect-headers",
                "--connect-timeout",
                "30",
                "--speed-limit",
                "1024",
                "--speed-time",
                "60",
            ])
            .args(args)
            .arg("--")
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()?;
        let result = read(&mut BufReader::new(child.stdout.take().unwrap()));
        if result.is_err() {
            let _ = child.kill();
        }
        let status = child.wait()?;
        // Preserve a parser error if we killed curl. For an independent curl
        // failure report its exit status instead of a secondary, empty stream.
        if !status.success() && (status.code().is_some() || result.is_ok()) {
            refuse!("IPSW transfer failed (curl {status})");
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicU64, Ordering};

    const HEAD: &str = "HTTP/2 200\r\nContent-Length: 3\r\nETag: \"one\"\r\n\r\n";
    const TAIL: &str =
        "HTTP/2 206\r\nContent-Length: 1\r\nETag: \"one\"\r\nContent-Range: bytes 2-2/3\r\n\r\nc";
    const PIN: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn release() -> Release {
        Release {
            product: "Mac16,13".into(),
            version: "27.3.1".into(),
            build: "26C91".into(),
            url: "https://updates.cdn-apple.com/2026FallFCS/fixture/UniversalMac_27.3.1_26C91_Restore.ipsw".into(),
            sha1: "a9993e364706816aba3e25717850c26c9cd0d89d".into(),
        }
    }

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            static COUNT: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "sysfw-cache-{}-{}",
                std::process::id(),
                COUNT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            Self(dir)
        }

        fn entry(&self) -> PathBuf {
            let entries: Vec<_> = fs::read_dir(&self.0)
                .unwrap()
                .map(|e| e.unwrap().path())
                .collect();
            assert_eq!(entries.len(), 1);
            entries[0].clone()
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct Fake<'a> {
        head: &'a str,
        body: &'a str,
        resume: bool,
    }
    impl Transport for Fake<'_> {
        fn request<T>(
            &self,
            url: &str,
            args: &[&str],
            read: impl FnOnce(&mut dyn BufRead) -> Result<T>,
        ) -> Result<T> {
            assert_eq!(url, release().url);
            let response = if args == ["--head"] {
                self.head
            } else {
                assert_eq!(args.contains(&"--range"), self.resume);
                if self.resume {
                    assert!(args.windows(2).any(|pair| pair == ["--range", "2-"]));
                }
                assert!(args.contains(&"--header"));
                assert!(args.contains(&"--max-filesize"));
                self.body
            };
            assert!(!response.is_empty(), "unexpected network request");
            read(&mut response.as_bytes())
        }
    }

    fn fetch(dir: &Path, response: &str, resume: bool) -> Result<CachedIpsw> {
        let client = Fake {
            head: HEAD,
            body: response,
            resume,
        };
        download_with(&client, dir, &release(), Some(PIN), false, |path| {
            assert_eq!(fs::read(path)?, b"abc");
            Ok(())
        })
    }

    #[test]
    fn both_digests_share_one_non_seekable_readback() {
        // RFC 6234 test 3 crosses several buffers and ends mid-buffer.
        let mut input = io::repeat(b'a').take(1_000_000);
        let (one, two) = digests(&mut input, 1_000_000).unwrap();
        assert_eq!(input.limit(), 0);
        assert_eq!(hex(&one), "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
        assert_eq!(
            hex(&two),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn both_short_and_long_readback_fail_including_large_offsets() {
        for size in [2, 4, (1u64 << 32) + 3, MAX_IPSW] {
            let mut input = &b"abc"[..];
            assert!(matches!(digests(&mut input, size), Err(Error::Refused(_))));
        }
        let mut truncated = io::repeat(0).take(500_000);
        assert!(matches!(
            digests(&mut truncated, 600_000),
            Err(Error::Refused(_))
        ));
    }

    #[test]
    fn resume_offsets_and_lengths_support_full_size_mac_images() {
        let entity = Entity {
            size: 25_731_481_818,
            etag: "\"one\"".into(),
        };
        let offset = 20_000_000_000;
        let reply = concat!(
            "HTTP/2 206\r\nContent-Length: 5731481818\r\nETag: \"one\"\r\n",
            "Content-Range: bytes 20000000000-25731481817/25731481818\r\n\r\n"
        );
        let response = headers(&mut reply.as_bytes(), Some((&entity, offset))).unwrap();
        assert_eq!(response.size + offset, entity.size);
        let wrong = reply.replace("20000000000-", "10000000000-");
        assert!(headers(&mut wrong.as_bytes(), Some((&entity, offset))).is_err());
    }

    #[test]
    fn interrupted_range_resumes_only_if_server_confirms_it() {
        let dir = Temp::new();
        assert!(fetch(&dir.0, &format!("{HEAD}ab"), false).is_err());
        for invalid in [
            format!("{HEAD}abc"),
            TAIL.replace("2-2/3", "1-1/3"),
            TAIL.replace("one", "two"),
            format!("{TAIL}x"),
        ] {
            assert!(fetch(&dir.0, &invalid, true).is_err());
            assert_eq!(fs::read(dir.entry()).unwrap(), b"ab");
        }
        let hit = fetch(&dir.0, TAIL, true).unwrap();
        assert!(!hit.reused);
        assert_eq!(hit.resumed_from, 2);
        assert_eq!(hit.sha256, PIN);
        assert_eq!(hit.size, 3);
        assert_eq!(hit.path, dir.entry());
        assert_eq!(fs::metadata(&hit.path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::read(hit.path).unwrap(), b"abc");
    }

    #[test]
    fn a_new_etag_starts_a_different_partial() {
        let dir = Temp::new();
        assert!(fetch(&dir.0, &format!("{HEAD}ab"), false).is_err());
        let head = HEAD.replace("one", "two");
        let client = Fake {
            head: &head,
            body: &format!("{head}abc"),
            resume: false,
        };
        let cached = download_with(&client, &dir.0, &release(), None, false, |_| Ok(())).unwrap();
        assert_eq!(cached.resumed_from, 0);
    }

    #[test]
    fn checksum_pin_and_manifest_all_gate_publication_and_reuse() {
        let dir = Temp::new();
        assert!(fetch(&dir.0, &format!("{HEAD}bad"), false).is_err());
        assert!(fs::read_dir(&dir.0).unwrap().next().is_none());
        let client = Fake {
            head: HEAD,
            body: &format!("{HEAD}abc"),
            resume: false,
        };
        let wrong = "00".repeat(32);
        assert!(
            download_with(
                &client,
                &dir.0,
                &release(),
                Some(&wrong),
                false,
                |_| panic!()
            )
            .is_err()
        );
        assert_eq!(dir.entry().extension().unwrap(), "part");
        let reject = |_: &Path| Err(Error::Refused("wrong build".into()));
        let client = Fake {
            head: HEAD,
            body: "",
            resume: false,
        };
        assert!(download_with(&client, &dir.0, &release(), None, false, reject).is_err());
        assert_eq!(dir.entry().extension().unwrap(), "part");
        let hit = fetch(&dir.0, "", false).unwrap();
        assert_eq!(hit.path.extension().unwrap(), "ipsw");
        let offline = Fake {
            head: "",
            body: "",
            resume: false,
        };
        assert!(download_with(&offline, &dir.0, &release(), None, true, reject).is_err());
        assert!(
            download_with(
                &offline,
                &dir.0,
                &release(),
                Some(&wrong),
                true,
                |_| panic!()
            )
            .is_err()
        );
        let reused =
            download_with(&offline, &dir.0, &release(), Some(PIN), true, |_| Ok(())).unwrap();
        assert!(reused.reused);
        assert_eq!(reused.path, hit.path);
        fs::write(&hit.path, b"bad").unwrap();
        assert!(download_with(&offline, &dir.0, &release(), None, true, |_| panic!()).is_err());
    }

    #[test]
    fn no_network_or_writes_on_invalid_input_or_offline_miss() {
        let dir = Temp::new();
        let absent = dir.0.join("absent");
        let client = Fake {
            head: "",
            body: "",
            resume: false,
        };
        let mut bad = release();
        bad.url = "https://not-apple.invalid/mac.ipsw".into();
        assert!(download_with(&client, &absent, &bad, None, false, |_| panic!()).is_err());
        let mut bad = release();
        bad.sha1.clear();
        assert!(download_with(&client, &absent, &bad, None, false, |_| panic!()).is_err());
        assert!(
            download_with(
                &client,
                &absent,
                &release(),
                Some("12"),
                false,
                |_| panic!()
            )
            .is_err()
        );
        assert!(download_with(&client, &absent, &release(), None, true, |_| panic!()).is_err());
        assert!(!absent.exists());
    }

    #[test]
    fn retry_does_not_depend_on_an_inherited_descriptor_closing() {
        let dir = Temp::new();
        let lock = File::open(&dir.0).unwrap();
        lock.try_lock().unwrap();
        let guard = CacheLock(&lock);
        let inherited = lock.try_clone().unwrap();
        let retry = File::open(&dir.0).unwrap();
        assert!(retry.try_lock().is_err());
        drop(guard);
        drop(lock);
        retry.try_lock().unwrap();
        drop(inherited);
    }

    #[test]
    fn no_shared_cache_alias_or_concurrent_mutation() {
        let dir = Temp::new();
        let lock = File::open(&dir.0).unwrap();
        lock.try_lock().unwrap();
        assert!(fetch(&dir.0, "", false).is_err());
        lock.unlock().unwrap();
        drop(lock);
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(fetch(&dir.0, "", false).is_err());
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(fetch(&dir.0, &format!("{HEAD}ab"), false).is_err());
        let original = dir.entry();
        let saved = dir.0.join("saved");
        fs::rename(&original, &saved).unwrap();
        symlink(&saved, &original).unwrap();
        assert!(fetch(&dir.0, TAIL, true).is_err());
        fs::remove_file(&original).unwrap();
        fs::hard_link(&saved, &original).unwrap();
        assert!(fetch(&dir.0, TAIL, true).is_err());
        assert_eq!(fs::read(&saved).unwrap(), b"ab");
    }

    #[test]
    fn a_replaced_partial_cannot_be_published_as_verified() {
        let dir = Temp::new();
        let client = Fake {
            head: HEAD,
            body: &format!("{HEAD}abc"),
            resume: false,
        };
        let result = download_with(&client, &dir.0, &release(), None, false, |fd| {
            let part = dir.entry();
            fs::rename(&part, dir.0.join("original"))?;
            fs::write(&part, b"new")?;
            assert_eq!(fs::read(fd)?, b"abc");
            Ok(())
        });
        assert!(matches!(result, Err(Error::Refused(_))));
        assert!(
            fs::read_dir(&dir.0).unwrap().all(|entry| !entry
                .unwrap()
                .path()
                .to_string_lossy()
                .ends_with(".ipsw"))
        );
    }

    #[test]
    fn ambiguous_or_unbounded_response_headers_are_refused() {
        for invalid in [
            HEAD.replace("200", "302"),
            HEAD.replace("ETag", "Content-Length: 3\r\nETag"),
            HEAD.replace("ETag", "Content-Encoding: gzip\r\nETag"),
            HEAD.replace("ETag", "Transfer-Encoding: chunked\r\nETag"),
            HEAD.replace("ETag: ", "ETag: W/"),
            HEAD.replace("Length: 3", "Length: 0"),
            HEAD.replace("Length: 3", "Length: 85899345920"),
            HEAD.replace("one", &"x".repeat(65_536)),
        ] {
            assert!(headers(&mut invalid.as_bytes(), None).is_err());
        }
    }
}
