//! The allocation body v2 of a record's `0x02` trailer: which option served a case, and by which split. The
//! page is `contract/allocation-v2/README.md` of the shared contract; the examples are
//! `conformance/allocation-v2/vectors.json`.
//!
//! No digest binds this trailer: it is what the server recorded, not what it signed. The unit is a tag that
//! only the holder of the customer's key can compute, so this reader shows it and cannot check it.

/// The version byte leading an allocation body v2.
pub const ALLOCATION_V2: u8 = 0x02;

/// The unit of a split: a tag under the customer's key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitTag {
    pub tag: [u8; 16],
    pub bucket_version: u8,
    pub key_id: [u8; 4],
}

/// One decoded allocation body v2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllocationV2 {
    /// `none`, `split` or `router`.
    pub mode: &'static str,
    pub option: String,
    pub option_version: String,
    /// The option's share of the cases, in hundredths of a percent; 0 under a router.
    pub share_bp: u16,
    pub decision_point: String,
    /// `(kind, version of the rules that named it)`.
    pub case_kind: Option<(String, String)>,
    pub unit: Option<UnitTag>,
    /// `(experiment id, snapshot id)` of a split.
    pub test: Option<(String, String)>,
}

/// Decode a whole body (version byte included). The refusal is the page's name.
pub fn decode_allocation_v2(body: &[u8]) -> Result<AllocationV2, &'static str> {
    let mut b = Body(body);
    if b.byte()? != ALLOCATION_V2 {
        return Err("version");
    }
    let mode = match b.byte()? {
        1 => "none",
        2 => "split",
        3 => "router",
        _ => return Err("mode"),
    };
    let option = b.text(1)?;
    let option_version = b.text(1)?;
    let share_bp = u16::from_le_bytes(b.fixed()?);
    match (mode, share_bp) {
        (_, 10_001..) => return Err("share_range"),
        ("router", 0) => {}
        ("router", _) => return Err("share_of_the_router"),
        (_, 0) => return Err("share_range"),
        ("none", s) if s != 10_000 => return Err("share_without_a_split"),
        _ => {}
    }
    let decision_point = b.text(0)?;
    let case_kind = match b.byte()? {
        0 => None,
        1 => Some((b.text(1)?, b.text(1)?)),
        _ => return Err("case_kind_byte"),
    };
    let unit = match b.byte()? {
        0 if mode == "split" => return Err("split_without_a_unit"),
        0 => None,
        1 => {
            let tag = b.fixed()?;
            let bucket_version = b.byte()?;
            if bucket_version == 0 {
                return Err("bucket_version");
            }
            Some(UnitTag {
                tag,
                bucket_version,
                key_id: b.fixed()?,
            })
        }
        _ => return Err("unit_byte"),
    };
    let test = if mode == "split" {
        Some((b.text(1)?, b.text(1)?))
    } else {
        None
    };
    if !b.0.is_empty() {
        return Err("bytes_left_over");
    }
    Ok(AllocationV2 {
        mode,
        option,
        option_version,
        share_bp,
        decision_point,
        case_kind,
        unit,
        test,
    })
}

struct Body<'a>(&'a [u8]);

impl<'a> Body<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let (head, rest) = self.0.split_at_checked(n).ok_or("cut_off")?;
        self.0 = rest;
        Ok(head)
    }
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], &'static str> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }
    fn byte(&mut self) -> Result<u8, &'static str> {
        Ok(self.fixed::<1>()?[0])
    }
    /// A text of `min` to 256 bytes behind its little-endian length.
    fn text(&mut self, min: usize) -> Result<String, &'static str> {
        let n = u32::from_le_bytes(self.fixed()?);
        let raw = self.take(usize::try_from(n).map_err(|_| "cut_off")?)?;
        match raw.len() {
            n if n < min => Err("text_empty"),
            257.. => Err("text_too_long"),
            _ => String::from_utf8(raw.to_vec()).map_err(|_| "text_not_utf8"),
        }
    }
}
