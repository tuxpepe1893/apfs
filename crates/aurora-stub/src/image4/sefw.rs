// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Parse the outer SE update package. The two BuildManifest hashes cover
//! UPLD records, not every transaction in the following command streams.
use super::{Error, OCTET_STRING, SEQUENCE, Tlv, UNIVERSAL, children, ia5, malformed, uint, whole};
use crate::hash::sha256;

fn sequence<'a>(field: &Tlv<'a>) -> Result<Vec<Tlv<'a>>, Error> {
    if field.class != UNIVERSAL || field.tag != SEQUENCE || !field.constructed {
        return Err(malformed("expected a SE update sequence"));
    }
    children(field.value)
}

fn octets(field: &Tlv<'_>) -> bool {
    field.class == UNIVERSAL && field.tag == OCTET_STRING && !field.constructed
}

pub(crate) fn check(
    raw: &[u8],
    production: &[u8],
    development: &[u8],
) -> Result<[usize; 2], Error> {
    let fields = sequence(&whole(raw)?)?;
    let [version, packages] = fields.as_slice() else {
        return Err(malformed("unexpected SE update fields"));
    };
    if uint(version)? != 1
        || production == development
        || production.len() != 32
        || development.len() != 32
    {
        return Err(malformed("unknown SE update version or ambiguous digests"));
    }
    let packages = sequence(packages)?;
    if packages.len() != 2 {
        return Err(malformed("expected both SE update records"));
    }
    let mut counts = [0; 2];
    for package in packages {
        let record = sequence(&package)?;
        let [revision, identifier, label, header, stream] = record.as_slice() else {
            return Err(malformed("unexpected SE package fields"));
        };
        if uint(revision)? != 0
            || !octets(identifier)
            || identifier.value.len() != 32
            || ia5(label)?.is_empty()
            || !ia5(label)?.iter().all(u8::is_ascii_graphic)
        {
            return Err(malformed("invalid SE update record"));
        }
        let parts = sequence(header)?;
        let [magic, index, suffix @ ..] = parts.as_slice() else {
            return Err(malformed("missing SE UPLD index"));
        };
        if ia5(magic)? != b"UPLD"
            || sequence(index)?.is_empty()
            || !(suffix.is_empty() || (suffix.len() == 1 && octets(&suffix[0])))
        {
            return Err(malformed("invalid SE UPLD header"));
        }
        let digest = sha256(header.raw);
        let slot = if digest.as_slice() == production {
            0
        } else if digest.as_slice() == development {
            1
        } else {
            return Err(malformed("SE UPLD SHA-256 mismatch"));
        };
        let records = sequence(stream)?;
        if counts[slot] != 0
            || records.is_empty()
            || records.iter().any(|e| {
                e.class != UNIVERSAL || e.tag != SEQUENCE || !e.constructed || e.value.is_empty()
            })
        {
            return Err(malformed("duplicate SE update or unrecognized stream"));
        }
        counts[slot] = records.len();
    }
    Ok(counts)
}
