// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Some Aura kernels publish only the boot loader's reserved RAM copy of
//! the ADT. Prefer the kernel's sanitized sysfs export whenever it exists.
//! Never load phram, open a writable alias or read a flash partition.

use super::{AdtReader, AdtStorage, MAX_ADT, parse_adt_from, read_string};
use crate::error::{Error, Result, refuse};
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

// The Linux MTD character ABI reserves the odd minor for read-only opens.
const MTD_CHAR_MAJOR: u32 = 90;

#[derive(Debug, PartialEq)]
struct RamTree {
    index: u32,
    size: usize,
    readonly_minor: u32,
}

fn find(class: &Path) -> Result<Option<RamTree>> {
    let entries = match class.read_dir() {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut found = None;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(index) = name
            .to_str()
            .and_then(|s| s.strip_prefix("mtd"))
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let dir = entry.path();
        if name != format!("mtd{index}").as_str()
            || read_string(&dir, "name").as_deref() != Some("adt")
            || read_string(&dir, "type").as_deref() != Some("ram")
        {
            continue;
        }
        let minor = index
            .checked_mul(2)
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| Error::Refused("invalid ADT MTD index".into()))?;
        let alias = class.join(format!("mtd{index}ro"));
        let dev = |n| format!("{MTD_CHAR_MAJOR}:{n}");
        if found.is_some()
            || read_string(&dir, "of_node/label").as_deref() != Some("adt")
            || read_string(&dir, "of_node/compatible").as_deref() != Some("phram")
            || read_string(&dir, "dev") != Some(dev(minor - 1))
            || read_string(&alias, "dev") != Some(dev(minor))
        {
            refuse!("cannot establish a unique read-only phram ADT");
        }
        let size = read_string(&dir, "size")
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&len| (8..=MAX_ADT as usize).contains(&len))
            .ok_or_else(|| Error::Refused("invalid phram ADT length".into()))?;
        found = Some(RamTree {
            index,
            size,
            readonly_minor: minor,
        });
    }
    Ok(found)
}

impl RamTree {
    fn read(&self, devices: &Path) -> Result<AdtStorage> {
        let path = devices.join(format!("mtd{}ro", self.index));
        let expected = libc::makedev(MTD_CHAR_MAJOR, self.readonly_minor);
        let check = |m: fs::Metadata| -> Result<()> {
            if !m.file_type().is_char_device() || m.rdev() != expected {
                refuse!("phram ADT read-only node disagrees with sysfs");
            }
            Ok(())
        };
        check(path.symlink_metadata()?)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)?;
        check(file.metadata()?)?;
        parse_adt_from(&AdtReader {
            size: self.size,
            read_at: &|off, dest| file.read_exact_at(dest, off as u64),
        })
    }
}

pub(super) fn storage() -> Result<Option<AdtStorage>> {
    // SAFETY: geteuid has no preconditions. Match the root-only sysfs export.
    if unsafe { libc::geteuid() } != 0 {
        return Ok(None);
    }
    find(Path::new("/sys/class/mtd"))?
        .map(|tree| tree.read(Path::new("/dev")))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sysfw::tests::tmp;

    #[test]
    fn only_a_unique_ram_adt_with_a_matching_readonly_alias_is_eligible() {
        let d = tmp("phram");
        let node = |id: u32, kind: &str| {
            let dir = d.join(format!("mtd{id}"));
            fs::create_dir_all(dir.join("of_node")).unwrap();
            fs::write(dir.join("type"), kind).unwrap();
            fs::write(dir.join("name"), "adt\n").unwrap();
            fs::write(dir.join("dev"), format!("90:{}", id * 2)).unwrap();
            fs::write(dir.join("size"), "376832").unwrap();
            fs::write(dir.join("of_node/label"), b"adt\0").unwrap();
            fs::write(dir.join("of_node/compatible"), b"phram\0").unwrap();
            let ro = d.join(format!("mtd{id}ro"));
            fs::create_dir_all(&ro).unwrap();
            fs::write(ro.join("dev"), format!("90:{}", id * 2 + 1)).unwrap();
        };
        node(0, "nor");
        assert_eq!(find(&d).unwrap(), None);
        node(1, "ram");
        let tree = find(&d).unwrap().unwrap();
        assert_eq!(
            tree,
            RamTree {
                index: 1,
                size: 376832,
                readonly_minor: 3
            }
        );
        // Never try the other alias if the read-only node is unavailable.
        let dev = d.join("dev");
        fs::create_dir(&dev).unwrap();
        fs::write(dev.join("mtd1"), [0; 8]).unwrap();
        assert!(tree.read(&dev).is_err());
        fs::write(dev.join("mtd1ro"), [0; 8]).unwrap();
        assert!(tree.read(&dev).is_err());
        fs::write(d.join("mtd1ro/dev"), "90:2").unwrap();
        assert!(find(&d).is_err());
        fs::write(d.join("mtd1ro/dev"), "90:3").unwrap();
        fs::write(d.join("mtd1/size"), "16777217").unwrap();
        assert!(find(&d).is_err());
        fs::write(d.join("mtd1/size"), "376832").unwrap();
        fs::write(d.join("mtd1/of_node/compatible"), "different").unwrap();
        assert!(find(&d).is_err());
        fs::write(d.join("mtd1/of_node/compatible"), "phram").unwrap();
        node(2, "ram");
        assert!(find(&d).is_err());
        fs::remove_dir_all(d).unwrap();
    }
}
