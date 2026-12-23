//! Bounded YAML event reader. Keep scalars as strings and bound both alias replay and anchor storage.
use std::collections::BTreeMap;
use yaml_rust::parser::{Event, Parser};

pub(super) type Fields = BTreeMap<String, Vec<String>>;

struct Reader<'a> {
    source: Parser<std::str::Chars<'a>>,
    saved: BTreeMap<usize, Vec<Event>>,
    recording: Vec<(usize, usize, Vec<Event>)>,
    replay: std::vec::IntoIter<Event>,
    depth: usize,
    budget: usize,
}

fn charge(budget: &mut usize, event: &Event) -> Option<()> {
    let bytes = match event {
        Event::Scalar(s, ..) => s.len(),
        _ => 0,
    };
    *budget = budget.checked_sub(64 + bytes)?;
    Some(())
}

impl Reader<'_> {
    fn next(&mut self) -> Option<Event> {
        let raw = if let Some(e) = self.replay.next() {
            e
        } else {
            match self.source.next().ok()?.0 {
                Event::Alias(id) => {
                    // Only completed anchors, never a cycle or forward reference.
                    let events = self.saved.get(&id)?;
                    for e in events {
                        charge(&mut self.budget, e)?;
                    }
                    self.replay = events.clone().into_iter();
                    self.replay.next()?
                }
                e => e,
            }
        };
        let (id, event) = match raw {
            Event::Scalar(s, style, id, None) if s.len() <= 16384 && !s.contains('\0') => {
                (id, Event::Scalar(s, style, 0, None))
            }
            Event::MappingStart(id) => (id, Event::MappingStart(0)),
            Event::SequenceStart(id) => (id, Event::SequenceStart(0)),
            Event::Scalar(..) | Event::Alias(_) => return None,
            e => (0, e),
        };
        charge(&mut self.budget, &event)?;
        if id > 0 {
            if self.saved.len() + self.recording.len() >= 1024 {
                return None;
            }
            self.recording.push((id, self.depth, vec![]));
        }
        match event {
            Event::MappingStart(_) | Event::SequenceStart(_) => self.depth += 1,
            Event::MappingEnd | Event::SequenceEnd => self.depth = self.depth.checked_sub(1)?,
            _ => (),
        }
        if self.depth > 24 {
            return None;
        }
        for (_, _, events) in &mut self.recording {
            charge(&mut self.budget, &event)?;
            events.push(event.clone());
        }
        if self
            .recording
            .last()
            .is_some_and(|(_, level, _)| *level == self.depth)
        {
            let (id, _, events) = self.recording.pop()?;
            self.saved.insert(id, events);
        }
        Some(event)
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
        let mut inherited = Fields::new();
        let mut merged = false;
        loop {
            let key = match self.next()? {
                Event::MappingEnd => {
                    if fields.contains_key("ws-opts") {
                        inherited.retain(|k, _| !k.starts_with("ws-opts."));
                    }
                    if fields.contains_key("headers") {
                        inherited.retain(|k, _| !k.starts_with("headers."));
                    }
                    inherited.extend(fields);
                    return Some(inherited);
                }
                Event::Scalar(key, ..) if key.len() <= 80 && fields.len() < 64 => key,
                _ => return None,
            };
            if key.contains('.') {
                return None;
            }
            if key == "<<" {
                if merged {
                    return None;
                }
                merged = true;
                match self.next()? {
                    Event::MappingStart(_) => inherited = self.node()?,
                    Event::SequenceStart(_) => loop {
                        match self.next()? {
                            Event::SequenceEnd => break,
                            Event::MappingStart(_) => {
                                for (k, v) in self.node()? {
                                    inherited.entry(k).or_insert(v);
                                }
                            }
                            _ => return None,
                        }
                    },
                    _ => return None,
                }
                continue;
            }
            let val = match self.next()? {
                Event::MappingStart(_) if key == "ws-opts" || key == "headers" => {
                    let nested = self.node()?;
                    for (k, v) in nested {
                        if fields.insert(format!("{key}.{k}"), v).is_some() {
                            return None;
                        }
                    }
                    vec![String::new()]
                }
                Event::Scalar(text, ..) => vec![text],
                Event::SequenceStart(_) if key == "alpn" || key == "proxies" => {
                    let mut list = Vec::new();
                    loop {
                        match self.next()? {
                            Event::SequenceEnd => break,
                            Event::Scalar(text, ..)
                                if list.len() < if key == "alpn" { 64 } else { 4096 } =>
                            {
                                list.push(text)
                            }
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

pub(super) fn nodes(
    text: &str,
    mut emit: impl FnMut(Fields),
    mut group: impl FnMut(Fields),
    mut rules: Option<&mut Vec<String>>,
) -> Option<()> {
    let mut r = document(text)?;
    let mut found = false;
    let mut groups = false;
    let mut seen_rules = false;
    loop {
        match r.next()? {
            Event::MappingEnd => break,
            Event::Scalar(key, ..) if key == "rules" && rules.is_some() => {
                if seen_rules || r.next()? != Event::SequenceStart(0) {
                    return None;
                }
                seen_rules = true;
                let rules = rules.as_deref_mut()?;
                loop {
                    match r.next()? {
                        Event::SequenceEnd => break,
                        Event::Scalar(text, ..) if rules.len() < 8192 && text.len() <= 512 => {
                            rules.push(text)
                        }
                        _ => return None,
                    }
                }
            }
            Event::Scalar(key, ..) if key == "proxy-groups" => {
                if groups || r.next()? != Event::SequenceStart(0) {
                    return None;
                }
                groups = true;
                let mut count = 0;
                loop {
                    match r.next()? {
                        Event::SequenceEnd => break,
                        Event::MappingStart(_) if count < 512 => {
                            group(r.node()?);
                            count += 1;
                        }
                        _ => return None,
                    }
                }
            }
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

/// Read the cached source at VPN startup, including aliases. Only complete
/// supported rule lists will be offered by the phone route switch.
pub fn cached_rules(text: &str) -> Option<Vec<String>> {
    let mut result = Vec::new();
    nodes(text, |_| {}, |_| {}, Some(&mut result))?;
    (!result.is_empty()).then_some(result)
}

#[test]
fn read_rules_from_bounded_yaml_events() {
    let text = "common: &r [\"DOMAIN,a.test,DIRECT\", \"MATCH,PROXY\"]\nproxies: []\nrules: *r\n";
    assert_eq!(
        cached_rules(text).unwrap(),
        ["DOMAIN,a.test,DIRECT", "MATCH,PROXY"]
    );
    assert!(cached_rules(&format!("{text}rules: []")).is_none());
    assert!(cached_rules("proxies: []\nrules: [[nested]]").is_none());
}

fn document(text: &str) -> Option<Reader<'_>> {
    if text.len() > 4 * 1024 * 1024 || text.contains('\0') {
        return None;
    }
    let mut r = Reader {
        source: Parser::new(text.trim_start_matches('\u{feff}').chars()),
        saved: BTreeMap::new(),
        recording: Vec::new(),
        replay: vec![].into_iter(),
        depth: 0,
        budget: 16 * 1024 * 1024,
    };
    for e in [
        Event::StreamStart,
        Event::DocumentStart,
        Event::MappingStart(0),
    ] {
        if r.next()? != e {
            return None;
        }
    }
    Some(r)
}

// Reuse the bounded event stream for provider documents. Move inherited
// values rather than cloning expanded mappings. Never coerce passwords,
// node labels or ports into YAML booleans or floating-point values.
use serde_json::{Map, Value};

impl Reader<'_> {
    fn mapping(&mut self) -> Option<Value> {
        let mut explicit = Map::new();
        let mut inherited = Map::new();
        let mut merged = false;
        loop {
            let k = match self.next()? {
                Event::MappingEnd => break,
                Event::Scalar(k, ..) => k,
                _ => return None,
            };
            let e = self.next()?;
            let v = self.value(e)?;
            if k == "<<" {
                if merged {
                    return None;
                }
                merged = true;
                let parts = match v {
                    Value::Array(parts) => parts,
                    v => vec![v],
                };
                for part in parts {
                    let Value::Object(map) = part else {
                        return None;
                    };
                    for (k, v) in map {
                        inherited.entry(k).or_insert(v);
                    }
                }
            } else if explicit.insert(k, v).is_some() {
                return None;
            }
        }
        inherited.extend(explicit);
        Some(Value::Object(inherited))
    }
    fn value(&mut self, e: Event) -> Option<Value> {
        match e {
            Event::Scalar(s, ..) => Some(Value::String(s)),
            Event::MappingStart(_) => self.mapping(),
            Event::SequenceStart(_) => {
                let mut list = Vec::new();
                loop {
                    let e = self.next()?;
                    if e == Event::SequenceEnd {
                        break;
                    }
                    if list.len() >= 8192 {
                        return None;
                    }
                    list.push(self.value(e)?);
                }
                Some(Value::Array(list))
            }
            _ => None,
        }
    }
}

pub(super) fn provider_document(text: &str) -> Option<Value> {
    let mut r = document(text)?;
    let obj = r.mapping()?;
    (r.next()? == Event::DocumentEnd && r.next()? == Event::StreamEnd).then_some(obj)
}
