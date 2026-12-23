//! Resolve referenced Clash dependencies before the phone opens its DB transaction.
//! No recursive downloads, credentials from the parent request, or file providers.
use super::clash_yaml::provider_document;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use url::Url;

const LIMIT: usize = 4 * 1024 * 1024;
const MAX_REQUESTS: usize = 12;

fn array<'a>(obj: &'a Value, key: &str) -> Option<&'a [Value]> {
    match obj.get(key) {
        None => Some(&[]),
        Some(v) => Some(v.as_array()?),
    }
}

fn dependency(root: &Value, proxy: bool, name: &str, parent: &str) -> Option<String> {
    let source = root
        .get(if proxy {
            "proxy-providers"
        } else {
            "rule-providers"
        })?
        .get(name)?;
    for k in source.as_object()?.keys() {
        match k.as_str() {
            "type" | "url" | "path" | "interval" => (),
            "health-check" if proxy => (),
            "behavior" | "format" if !proxy => (),
            _ => return None,
        }
    }
    if source.get("type")?.as_str()? != "http" {
        return None;
    }
    let parent = Url::parse(parent).ok()?;
    let raw = source.get("url")?.as_str()?;
    if raw.len() > 4096 || raw.contains('\\') || raw.chars().any(char::is_control) {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    if parent.scheme() != "https"
        || url.scheme() != "https"
        || url.fragment().is_some()
        || url.password().is_some()
        || !url.username().is_empty()
    {
        return None;
    }
    // Remote nodes inherit this subscription's policy only from its own HTTPS origin.
    if url.origin() != parent.origin()
        && (proxy
            || url.port().is_some()
            || !matches!(
                url.host_str()?,
                "raw.githubusercontent.com" | "cdn.jsdelivr.net" | "fastly.jsdelivr.net"
            ))
    {
        return None;
    }
    Some(url.to_string())
}

fn rule_ref(rule: &str) -> Option<(&str, &str, bool)> {
    let mut fields = rule.split(',').map(str::trim);
    if !fields.next()?.eq_ignore_ascii_case("RULE-SET") {
        return None;
    }
    let name = fields.next()?;
    let target = fields.next()?;
    let no = match fields.next() {
        None => false,
        Some("no-resolve") => true,
        _ => return None,
    };
    (!name.is_empty() && !target.is_empty() && fields.next().is_none())
        .then_some((name, target, no))
}

fn requests(root: &Value, parent: &str) -> Option<Vec<String>> {
    let mut urls = BTreeSet::new();
    let mut refs = BTreeSet::new();
    for g in array(root, "proxy-groups")? {
        for n in array(g, "use")? {
            refs.insert((true, n.as_str()?));
        }
    }
    for r in array(root, "rules")? {
        let r = r.as_str()?;
        if r.split(',').next()?.trim().eq_ignore_ascii_case("RULE-SET") {
            refs.insert((false, rule_ref(r)?.0));
        }
    }
    if refs.len() > MAX_REQUESTS {
        return None;
    }
    for (proxy, n) in refs {
        urls.insert(dependency(root, proxy, n, parent)?);
    }
    Some(urls.into_iter().collect())
}

pub fn plan(text: &str, parent: &str) -> Option<Vec<String>> {
    if !text.contains("proxy-providers") && !text.contains("rule-providers") {
        return Some(vec![]);
    }
    requests(&provider_document(text)?, parent)
}

fn normalize(raw: &str, behavior: &str, target: &str, no: bool) -> Option<String> {
    let raw = raw.trim();
    if raw.len() > 480 || raw.is_empty() || raw.chars().any(char::is_control) {
        return None;
    }
    let (kind, item, local_no) = match behavior {
        "domain" if !raw.contains(',') => {
            if let Some(domain) = raw.strip_prefix("+.") {
                ("DOMAIN-SUFFIX", domain, false)
            } else if raw.starts_with('.') {
                return None;
            } else {
                ("DOMAIN", raw, false)
            }
        }
        "ipcidr" if !raw.contains(',') => (
            if raw.contains(':') {
                "IP-CIDR6"
            } else {
                "IP-CIDR"
            },
            raw,
            false,
        ),
        "classical" => {
            let mut parts = raw.split(',').map(str::trim);
            let k = parts.next()?;
            let v = parts.next()?;
            let flag = match parts.next() {
                None => false,
                Some("no-resolve") => true,
                _ => return None,
            };
            if parts.next().is_some() {
                return None;
            }
            (k, v, flag)
        }
        _ => return None,
    };
    let kind = kind.to_ascii_uppercase();
    let ip = match kind.as_str() {
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD"
            if !local_no
                && item.is_ascii()
                && !item.contains(['*', ' ', '/'])
                && item.len() <= 253 =>
        {
            false
        }
        "GEOSITE" if !local_no => false,
        "IP-CIDR" | "IP-CIDR6" => {
            let (ip, bits) = item.split_once('/')?;
            let address = ip.parse::<std::net::IpAddr>().ok()?;
            if (kind == "IP-CIDR") != address.is_ipv4()
                || bits.parse::<u8>().ok()? > if address.is_ipv4() { 32 } else { 128 }
            {
                return None;
            }
            true
        }
        "GEOIP" if item.len() == 2 && item.bytes().all(|b| b.is_ascii_alphabetic()) => true,
        _ => return None,
    };
    let suffix = if ip && (local_no || no) {
        ",no-resolve"
    } else {
        ""
    };
    let out = format!("{kind},{item},{target}{suffix}");
    (!item.is_empty() && out.len() <= 512).then_some(out)
}

fn payload(def: &Value, body: &str) -> Option<Vec<Value>> {
    let values = match def.get("format").map_or(Some("yaml"), Value::as_str)? {
        "yaml" => provider_document(body)?.get_mut("payload")?.take(),
        "text" => Value::Array(
            body.trim_start_matches('\u{feff}')
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with(['#', ';']))
                .take(8193)
                .map(Value::from)
                .collect(),
        ),
        _ => return None,
    };
    let Value::Array(values) = values else {
        return None;
    };
    (1..=8192).contains(&values.len()).then_some(values)
}

/// Bodies are positional, paired with the sorted, deduplicated plan on both sides of FFI.
pub fn resolve(text: &str, parent: &str, bodies: &[String]) -> Option<String> {
    let mut root = provider_document(text)?;
    let urls = requests(&root, parent)?;
    if bodies.len() != urls.len()
        || bodies
            .iter()
            .try_fold(LIMIT, |n, b| n.checked_sub(b.len()))?
            .checked_sub(text.len())
            .is_none()
    {
        return None;
    }
    let body = |url: &String| {
        bodies
            .get(urls.binary_search(url).ok()?)
            .map(String::as_str)
    };
    let mut proxies = std::mem::take(root.as_object_mut()?.entry("proxies").or_insert(json!([])));
    let nodes = proxies.as_array_mut()?;
    let mut seen = BTreeSet::new();
    for n in nodes.iter() {
        if !seen.insert(n.get("name")?.as_str()?.to_owned()) {
            return None;
        }
    }
    let mut groups = std::mem::take(
        root.as_object_mut()?
            .entry("proxy-groups")
            .or_insert(json!([])),
    );
    let mut pool = BTreeMap::<String, Vec<Value>>::new();
    let mut budget = LIMIT;
    for g in groups.as_array_mut()? {
        let Some(uses) = g.as_object_mut()?.remove("use") else {
            continue;
        };
        let list = g
            .as_object_mut()?
            .entry("proxies")
            .or_insert(json!([]))
            .as_array_mut()?;
        for entry in uses.as_array()? {
            let key = entry.as_str()?;
            if !pool.contains_key(key) {
                let url = dependency(&root, true, key, parent)?;
                let mut doc = provider_document(body(&url)?)?;
                let Value::Array(batch) = doc.get_mut("proxies")?.take() else {
                    return None;
                };
                if batch.is_empty() || nodes.len() + batch.len() > 4096 {
                    return None;
                }
                let mut labels = vec![];
                for node in batch {
                    let label = node.get("name")?.as_str()?;
                    if label.len() > 256 || !seen.insert(label.to_owned()) {
                        return None;
                    }
                    labels.push(Value::from(label));
                    nodes.push(node);
                }
                pool.insert(key.to_owned(), labels);
            }
            for label in pool.get(key)? {
                budget = budget.checked_sub(64 + label.as_str()?.len())?;
                if list.len() >= 4096 {
                    return None;
                }
                list.push(label.clone());
            }
        }
    }
    let mut rules = Vec::new();
    let mut sets = BTreeMap::new();
    for r in array(&root, "rules")? {
        if let Some((name, target, no)) = rule_ref(r.as_str()?) {
            let def = root.get("rule-providers")?.get(name)?;
            let behavior = def.get("behavior")?.as_str()?;
            if !sets.contains_key(name) {
                let url = dependency(&root, false, name, parent)?;
                let list = payload(def, body(&url)?)?;
                for v in &list {
                    budget = budget.checked_sub(64 + v.as_str()?.len())?;
                }
                sets.insert(name, list);
            }
            for item in sets.get(name)? {
                if rules.len() >= 8192 {
                    return None;
                }
                rules.push(Value::String(normalize(
                    item.as_str()?,
                    behavior,
                    target,
                    no,
                )?));
            }
        } else {
            if rules.len() >= 8192 {
                return None;
            }
            rules.push(r.clone());
        }
    }
    // Preserve the original document separately in the subscription cache.
    let dns = root
        .get("dns")
        .map(|d| format!("dns: {d}\n"))
        .unwrap_or_default();
    let result = format!(
        "proxies: {proxies}\nproxy-groups: {groups}\nrules: {}\n{dns}",
        Value::Array(rules)
    );
    if result.len() > LIMIT {
        return None;
    }
    let (sub, _) = super::decode_subscription(result.as_bytes()).ok()?;
    if sub.skipped != 0 || sub.groups.len() != groups.as_array()?.len() {
        return None;
    }
    let lines = super::cached_rules(&result);
    if !sets.is_empty() {
        ytflow::config::plugin::phone_rules(&lines?, &sub.groups)?;
    }
    if sub.proxies.len() != proxies.as_array()?.len() {
        return None;
    }
    Some(result)
}

/// Only offer a separate resolver choice for a complete supported upstream list.
/// DNS listener and synthetic addresses remain managed by the native VPN.
pub fn cached_dns(text: &str) -> Option<ytflow::config::plugin::PhoneDns> {
    if !text.contains("dns") {
        return None;
    }
    let root = provider_document(text)?;
    let dns = root.get("dns")?;
    if dns.get("enable")?.as_str()? != "true" {
        return None;
    }
    for key in dns.as_object()?.keys() {
        if !matches!(
            key.as_str(),
            "enable"
                | "nameserver"
                | "ipv6"
                | "listen"
                | "enhanced-mode"
                | "fake-ip-range"
                | "fake-ip-filter"
                | "default-nameserver"
        ) {
            return None;
        }
    }
    let servers = array(dns, "nameserver")?;
    if !(1..=4).contains(&servers.len()) {
        return None;
    }
    let servers = servers
        .iter()
        .map(|v| v.as_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()?;
    let ipv6 = match dns.get("ipv6").map_or(Some("false"), Value::as_str)? {
        "false" => false,
        "true" => true,
        _ => return None,
    };
    Some(ytflow::config::plugin::PhoneDns { servers, ipv6 })
}

#[cfg(test)]
mod tests {
    use super::*;
    const PARENT: &str = "https://feed.example/main";
    const TEXT: &str = r#"common: &base {type: http, interval: 300}
proxy-providers:
  west: {<<: *base, url: 'https://feed.example/a'}
proxy-groups:
  - {name: quick, type: url-test, use: [west]}
  - {name: backup, type: fallback, use: [west]}
rule-providers:
  names: {<<: *base, behavior: domain, url: 'https://feed.example/b'}
  addresses: {type: http, behavior: ipcidr, format: text, url: 'https://feed.example/c'}
rules:
  - DOMAIN,first.test,REJECT
  - RULE-SET,names,DIRECT
  - RULE-SET,addresses,quick,no-resolve
  - GEOSITE,cn,DIRECT
  - MATCH,quick
"#;
    fn bodies() -> Vec<String> {
        vec!["proxies: [{name: a, type: anytls, server: example.org, port: 443, password: '0001', skip-cert-verify: true, alpn: [h2, http/1.1]}, {name: b, type: http, server: example.org, port: 8080}]".into(),
        "payload: ['+.example.com', exact.test]".into(),"# test\n192.0.2.0/24\n2001:db8::/32\n".into()]
    }
    #[test]
    fn materialize_once_and_reload() {
        assert_eq!(plan(TEXT, PARENT).unwrap().len(), 3);
        let output = resolve(TEXT, PARENT, &bodies()).unwrap();
        let sub = super::super::decode_subscription(output.as_bytes())
            .unwrap()
            .0;
        assert_eq!(sub.proxies.len(), 2);
        assert_eq!(sub.groups[1].members, ["a", "b"]);
        assert_eq!(sub.groups[0].members, sub.groups[1].members);
        assert_eq!(
            super::super::cached_rules(&output).unwrap(),
            [
                "DOMAIN,first.test,REJECT",
                "DOMAIN-SUFFIX,example.com,DIRECT",
                "DOMAIN,exact.test,DIRECT",
                "IP-CIDR,192.0.2.0/24,quick,no-resolve",
                "IP-CIDR6,2001:db8::/32,quick,no-resolve",
                "GEOSITE,cn,DIRECT",
                "MATCH,quick"
            ]
        );
        assert!(output.contains("0001"));
        let with_dns=format!("{TEXT}dns: {{enable: true, ipv6: true, nameserver: [1.1.1.1, 'https://223.5.5.5/dns-query']}}");
        let resolved = resolve(&with_dns, PARENT, &bodies()).unwrap();
        let dns = cached_dns(&resolved).unwrap();
        assert_eq!(dns.servers.len(), 2);
        assert!(dns.ipv6);
        assert!(cached_dns(&with_dns.replace("ipv6: true", "fallback: [8.8.8.8]")).is_none());
        assert!(plan(&output, PARENT).unwrap().is_empty());
    }
    #[test]
    fn reject_unsafe_or_partial_snapshots() {
        for url in [
            "https://feed.example.evil/a",
            "https://127.0.0.1/a",
            "file:///a",
            "http://feed.example/a",
            "https://user@feed.example/a",
        ] {
            assert!(plan(&TEXT.replace("https://feed.example/a", url), PARENT).is_none());
        }
        assert!(resolve(TEXT, PARENT, &bodies()[..2]).is_none());
        let mut b = bodies();
        b[1] = "payload: ['+.safe,REJECT']".into();
        assert!(resolve(TEXT, PARENT, &b).is_none());
        assert!(resolve(
            &TEXT.replace("use: [west]", "use: [missing]"),
            PARENT,
            &bodies()
        )
        .is_none());
        assert!(provider_document("x: &a [*a]").is_none());
        assert!(provider_document("x: a\nx: b").is_none());
        assert_eq!(
            normalize(
                "IP-CIDR,10.0.0.0/8,no-resolve",
                "classical",
                "DIRECT",
                false
            )
            .unwrap(),
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"
        );
    }
}
