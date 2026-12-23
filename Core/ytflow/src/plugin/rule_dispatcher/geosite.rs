//! Immutable V2Fly domain sets. Indexes point into the image rather than
//! allocating a trie per subscription. See assets/build_geosite.py.
use super::RuleHandle;
#[cfg(feature = "plugins")]
use regex::bytes::{RegexSet, RegexSetBuilder};

#[derive(Clone, Copy)]
struct Block {
    count: usize,
    offsets: &'static [u8],
    bytes: &'static [u8],
}

impl Block {
    fn read(input: &mut &'static [u8]) -> Self {
        let count = u32::from_le_bytes(input[..4].try_into().unwrap()) as usize;
        let (offsets, bytes) = input[4..].split_at((count + 1) * 3);
        let block = Self {
            count,
            offsets,
            bytes,
        };
        *input = &bytes[block.offset(count)..];
        block
    }
    fn offset(&self, i: usize) -> usize {
        let b = &self.offsets[i * 3..];
        usize::from(b[0]) | (usize::from(b[1]) << 8) | (usize::from(b[2]) << 16)
    }
    fn get(&self, i: usize) -> &'static [u8] {
        &self.bytes[self.offset(i)..self.offset(i + 1)]
    }
    fn find(&self, s: &[u8], category: bool) -> Option<&'static [u8]> {
        let (mut l, mut r) = (0, self.count);
        while l < r {
            let mid = (l + r) / 2;
            let record = self.get(mid);
            let key = if category {
                record.split(|b| *b == 0).next()?
            } else {
                record
            };
            match key.cmp(s) {
                std::cmp::Ordering::Equal => return Some(record),
                std::cmp::Ordering::Less => l = mid + 1,
                std::cmp::Ordering::Greater => r = mid,
            }
        }
        None
    }
}

fn category(name: &str) -> Option<&'static [u8]> {
    let mut data = &include_bytes!("../../../assets/geosite.bin")[..];
    let name = name.to_ascii_lowercase();
    Block::read(&mut data)
        .find(name.as_bytes(), true)?
        .get(name.len() + 1..)
}

pub(crate) fn known(name: &str) -> bool {
    category(name).is_some()
}

#[cfg(feature = "plugins")]
pub(super) struct Site {
    keyword: Block,
    regex: Option<RegexSet>,
    suffix: Block,
    exact: Block,
    pub(super) handle: RuleHandle,
}

#[cfg(feature = "plugins")]
impl Site {
    pub(super) fn new(name: &str, handle: RuleHandle) -> Option<Self> {
        let mut data = category(name)?;
        let keyword = Block::read(&mut data);
        let patterns = Block::read(&mut data);
        let suffix = Block::read(&mut data);
        let exact = Block::read(&mut data);
        let regex = if patterns.count == 0 {
            None
        } else {
            let strings = (0..patterns.count)
                .map(|i| std::str::from_utf8(patterns.get(i)))
                .collect::<Result<Vec<_>, _>>()
                .ok()?;
            Some(
                RegexSetBuilder::new(strings)
                    .unicode(false)
                    .dfa_size_limit(128 * 1024)
                    .build()
                    .ok()?,
            )
        };
        Some(Self {
            keyword,
            regex,
            suffix,
            exact,
            handle,
        })
    }

    pub(super) fn matches(&self, name: &[u8]) -> bool {
        if self.exact.find(name, false).is_some() {
            return true;
        }
        let mut suffix = name;
        loop {
            if self.suffix.find(suffix, false).is_some() {
                return true;
            }
            let Some(i) = suffix.iter().position(|&b| b == b'.') else {
                break;
            };
            suffix = &suffix[i + 1..];
        }
        (0..self.keyword.count).any(|i| {
            let s = self.keyword.get(i);
            name.windows(s.len()).any(|w| w == s)
        }) || self.regex.as_ref().is_some_and(|re| re.is_match(name))
    }
}

#[cfg(feature = "plugins")]
#[test]
fn validate_all_bundled_categories() {
    let mut data = &include_bytes!("../../../assets/geosite.bin")[..];
    let list = Block::read(&mut data);
    assert!(list.count > 1000);
    for i in 0..list.count {
        let name = std::str::from_utf8(list.get(i).split(|b| *b == 0).next().unwrap()).unwrap();
        assert!(Site::new(name, RuleHandle(0)).is_some(), "{name}");
    }
}
