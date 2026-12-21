//! Bounded YAML event reader. Never resolve aliases or coerce numeric passwords.
use std::collections::BTreeMap;
use yaml_rust::parser::{Event, Parser};

pub(super) type Fields = BTreeMap<String, Vec<String>>;

struct Reader<'a>(Parser<std::str::Chars<'a>>);

impl Reader<'_> {
    fn next(&mut self) -> Option<Event> {
        match self.0.next().ok()?.0 {
            Event::Alias(_) => None,
            Event::Scalar(s, style, 0, None) if s.len() <= 16384 && !s.contains('\0') => {
                Some(Event::Scalar(s, style, 0, None))
            }
            Event::MappingStart(0) => Some(Event::MappingStart(0)),
            Event::SequenceStart(0) => Some(Event::SequenceStart(0)),
            Event::Scalar(..) | Event::MappingStart(_) | Event::SequenceStart(_) => None,
            e => Some(e),
        }
    }

    fn skip(&mut self, first: Event) -> Option<()> {
        let mut depth = 0;
        let mut e = first;
        loop {
            match e {
                Event::MappingStart(_) | Event::SequenceStart(_) => depth += 1,
                Event::MappingEnd | Event::SequenceEnd if depth > 0 => depth -= 1,
                Event::Scalar(..) => (),
                _ => return None,
            }
            if depth == 0 {
                return Some(());
            }
            if depth > 24 {
                return None;
            }
            e = self.next()?;
        }
    }

    fn node(&mut self) -> Option<Fields> {
        let mut fields = Fields::new();
        loop {
            let key = match self.next()? {
                Event::MappingEnd => return Some(fields),
                Event::Scalar(key, ..) if key.len() <= 80 && fields.len() < 64 => key,
                _ => return None,
            };
            let val = match self.next()? {
                Event::Scalar(text, ..) => vec![text],
                Event::SequenceStart(_) if key == "alpn" => {
                    let mut list = Vec::new();
                    loop {
                        match self.next()? {
                            Event::SequenceEnd => break,
                            Event::Scalar(text, ..) if list.len() < 64 => list.push(text),
                            _ => return None,
                        }
                    }
                    list
                }
                e => {
                    self.skip(e)?;
                    Vec::new()
                }
            };
            if fields.insert(key, val).is_some() {
                return None;
            }
        }
    }
}

pub(super) fn nodes(text: &str, mut emit: impl FnMut(Fields)) -> Option<()> {
    if text.len() > 4 * 1024 * 1024 || text.contains('\0') {
        return None;
    }
    let mut r = Reader(Parser::new(text.trim_start_matches('\u{feff}').chars()));
    for e in [
        Event::StreamStart,
        Event::DocumentStart,
        Event::MappingStart(0),
    ] {
        if r.next()? != e {
            return None;
        }
    }
    let mut found = false;
    loop {
        match r.next()? {
            Event::MappingEnd => break,
            Event::Scalar(key, ..) if key == "proxies" => {
                if found || r.next()? != Event::SequenceStart(0) {
                    return None;
                }
                found = true;
                let mut count = 0;
                loop {
                    match r.next()? {
                        Event::SequenceEnd => break,
                        Event::MappingStart(_) if count < 4096 => {
                            emit(r.node()?);
                            count += 1;
                        }
                        _ => return None,
                    }
                }
            }
            Event::Scalar(..) => {
                let e = r.next()?;
                r.skip(e)?;
            }
            _ => return None,
        }
    }
    (found && r.next()? == Event::DocumentEnd && r.next()? == Event::StreamEnd).then_some(())
}
