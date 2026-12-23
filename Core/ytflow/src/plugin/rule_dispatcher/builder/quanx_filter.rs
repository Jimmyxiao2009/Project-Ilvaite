use std::str::FromStr;
use std::{borrow::Cow, collections::BTreeMap};

use aho_corasick::AhoCorasick;
use cidr::{Ipv4Cidr, Ipv6Cidr};
use itertools::Itertools;

use crate::plugin::rule_dispatcher::set::{IdRangeHandle, RuleMappedAhoCorasick};

use super::*;

fn lookup<'a>(actions: &'a BTreeMap<&str, ActionHandle>, key: &str) -> Option<&'a ActionHandle> {
    actions
        .get(key)
        .or_else(|| actions.get(key.to_ascii_lowercase().as_str()))
}

struct QuanxDomainRule<'s> {
    domain: Cow<'s, [u8]>,
    action: ActionHandle,
}

struct QuanxIpRule<I> {
    set: I,
    action: ActionHandle,
    no_resolve: bool,
}

impl<'s> QuanxDomainRule<'s> {
    fn parse_line<'a>(
        mut segs: impl Iterator<Item = &'s str>,
        action_map: &BTreeMap<&'a str, ActionHandle>,
    ) -> Option<QuanxDomainRule<'s>> {
        let mut domain = Cow::Borrowed(segs.next().filter(|s| !s.is_empty())?);
        let action = lookup(action_map, segs.next()?)?;
        if domain.as_bytes().iter().any(|&b| b.is_ascii_uppercase()) {
            domain = Cow::Owned(domain.to_ascii_lowercase());
        }
        Some(Self {
            domain: match domain {
                Cow::Borrowed(b) => Cow::Borrowed(b.as_bytes()),
                Cow::Owned(b) => Cow::Owned(b.into_bytes()),
            },
            action: *action,
        })
    }
}

impl<I> QuanxIpRule<I> {
    fn parse_line<'s>(
        mut segs: impl Iterator<Item = &'s str>,
        mut set_parser: impl FnMut(&str) -> Option<I>,
        action_map: &BTreeMap<&str, ActionHandle>,
    ) -> Option<Self> {
        let item = set_parser(segs.next()?)?;
        let action = lookup(action_map, segs.next()?)?;
        let no_resolve = segs
            .next()
            .map_or(false, |s| s.eq_ignore_ascii_case("no-resolve"));
        Some(Self {
            set: item,
            action: *action,
            no_resolve,
        })
    }
}

fn push_id_range_handle_into_sorted(
    ranges: &mut Vec<IdRangeHandle>,
    idx: usize,
    handle: RuleHandle,
) {
    if let Some((idx_range, _)) = ranges.last_mut().filter(|(range, last)| {
        // A gap can contain a higher-priority rule of a different type.
        range.end == idx
            && last.action() == handle.action()
            && last.rule_id() + range.len() as u32 == handle.rule_id()
    }) {
        *idx_range = idx_range.start..idx_range.end.max(idx + 1);
        return;
    }
    ranges.push((idx..idx + 1, handle));
}

fn build_ac_from_line_segs<'s, S: Iterator<Item = &'s str>>(
    lines: impl Iterator<Item = (RuleId, S)>,
    accepted_rule_types: &'static [&'static str],
    action_map: &BTreeMap<&str, ActionHandle>,
    rule_ranges: &mut Vec<IdRangeHandle>,
) -> Option<AhoCorasick> {
    let it = lines
        .filter_map(|(id, mut segs)| {
            let rule_type = segs.next()?;
            accepted_rule_types
                .iter()
                .any(|r| rule_type.eq_ignore_ascii_case(r))
                .then_some((id, segs))
        })
        .filter_map(|(id, segs)| Some((id, QuanxDomainRule::parse_line(segs, action_map)?)))
        .enumerate()
        .map(|(ac_id, (rule_id, QuanxDomainRule { domain, action }))| {
            push_id_range_handle_into_sorted(rule_ranges, ac_id, RuleHandle::new(action, rule_id));
            domain
        });
    AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build(it)
        .ok()
}

fn build_ip_rules_from_line_segs<'s, 'r, 'f: 'r, S: Iterator<Item = &'s str>, I>(
    lines: impl Iterator<Item = (RuleId, S)> + 'r,
    accepted_rule_types: &'static [&'static str],
    action_map: &'r BTreeMap<&str, ActionHandle>,
    mut set_parser: impl FnMut(&str) -> Option<I> + 'r,
    first_resolving_rule_id: &'f mut Option<RuleId>,
) -> impl Iterator<Item = (I, RuleHandle)> + 'r {
    lines
        .filter_map(|(id, mut segs)| {
            let rule_type = segs.next()?;
            accepted_rule_types
                .iter()
                .any(|r| rule_type.eq_ignore_ascii_case(r))
                .then_some((id, segs))
        })
        .filter_map(move |(id, segs)| {
            Some((
                id,
                QuanxIpRule::parse_line(segs, &mut set_parser, action_map)?,
            ))
        })
        .map(
            move |(
                rule_id,
                QuanxIpRule {
                    set,
                    action,
                    no_resolve,
                },
            )| {
                if !no_resolve {
                    *first_resolving_rule_id =
                        Some(first_resolving_rule_id.unwrap_or(rule_id).min(rule_id));
                }
                let handle = RuleHandle::new(action, rule_id);
                (set, handle)
            },
        )
}

impl RuleSet {
    pub fn load_quanx_filter<'a, 's>(
        lines: impl Iterator<Item = &'s str> + Clone,
        action_map: &BTreeMap<&'a str, ActionHandle>,
        geoip_db: Option<Arc<[u8]>>,
    ) -> Option<Self> {
        let lines = lines
            .map(|l| l.trim())
            .filter(|l| !l.starts_with(['#', ';']) && !l.is_empty())
            .enumerate()
            .map(|(idx, l)| (idx as u32 + 1, l.split(',').map(|s| s.trim())));
        let (mut full_rule_ranges, mut sub_rule_ranges, mut keyword_rule_ranges) =
            (vec![], vec![], vec![]);
        let (full_ac, sub_ac, keyword_ac) = (
            build_ac_from_line_segs(
                lines.clone(),
                &["host", "domain"],
                action_map,
                &mut full_rule_ranges,
            )?,
            build_ac_from_line_segs(
                lines.clone(),
                &["host-suffix", "domain-suffix"],
                action_map,
                &mut sub_rule_ranges,
            )?,
            build_ac_from_line_segs(
                lines.clone(),
                &["host-keyword", "domain-keyword"],
                action_map,
                &mut keyword_rule_ranges,
            )?,
        );

        let mut sites = Vec::new();
        for (id, mut segs) in lines.clone() {
            if segs.next()?.eq_ignore_ascii_case("geosite") {
                if sites.len() >= 64 {
                    return None;
                }
                let name = segs.next()?;
                let action = lookup(action_map, segs.next()?)?;
                sites.push(super::super::geosite::Site::new(
                    name,
                    RuleHandle::new(*action, id),
                )?);
            }
        }
        let mut first_resolving_rule_id = None;
        let mut ipv4_rules = build_ip_rules_from_line_segs(
            lines.clone(),
            &["ip-cidr"],
            action_map,
            |s| Ipv4Cidr::from_str(s).ok(),
            &mut first_resolving_rule_id,
        )
        .collect_vec();
        ipv4_rules.sort_by_key(|(cidr, handle)| (cidr.first_address(), handle.rule_id()));
        let mut ipv6_rules = build_ip_rules_from_line_segs(
            lines.clone(),
            &["ip6-cidr", "ip-cidr6"],
            action_map,
            |s| Ipv6Cidr::from_str(s).ok(),
            &mut first_resolving_rule_id,
        )
        .collect_vec();
        ipv6_rules.sort_by_key(|(cidr, handle)| (cidr.first_address(), handle.rule_id()));
        let geoip_rule_it = build_ip_rules_from_line_segs(
            lines.clone(),
            &["geoip"],
            action_map,
            |s| Some(s.to_ascii_uppercase()),
            &mut first_resolving_rule_id,
        );
        use super::super::rules::geoip::{CountryData, GeoIpRuleMap};
        let iso_code_rule: GeoIpRuleMap = geoip_rule_it.collect();
        let geoip_rules = if iso_code_rule.is_empty() {
            None
        } else {
            let data = geoip_db.map_or(CountryData::Embedded, CountryData::Shared);
            Some(GeoIpSet {
                iso_code_rule,
                geoip_reader: maxminddb::Reader::from_source(data).ok()?,
            })
        };

        let no_resolve = lines
            .clone()
            .filter_map(|(id, mut segs)| {
                let kind = segs.next()?.to_ascii_lowercase();
                (matches!(kind.as_str(), "ip-cidr" | "ip-cidr6" | "ip6-cidr" | "geoip")
                    && segs.nth(2)?.eq_ignore_ascii_case("no-resolve"))
                .then_some(id)
            })
            .collect();
        let final_rule = lines
            .filter_map(|(id, mut segs)| {
                if !matches!(
                    segs.next()?.to_ascii_lowercase().as_str(),
                    "final" | "match"
                ) {
                    return None;
                }
                let action = lookup(action_map, segs.next()?)?;
                Some(RuleHandle::new(*action, id))
            })
            .next();

        Some(Self {
            sites,
            dst_domain_full: Some(RuleMappedAhoCorasick {
                handle_map: full_rule_ranges,
                ac: full_ac,
            }),
            dst_domain_sub: Some(RuleMappedAhoCorasick {
                handle_map: sub_rule_ranges,
                ac: sub_ac,
            }),
            dst_domain_keyword: Some(RuleMappedAhoCorasick {
                handle_map: keyword_rule_ranges,
                ac: keyword_ac,
            }),
            dst_ipv4_ordered_set: super::super::rules::ip::index_ranges(ipv4_rules),
            dst_ipv6_ordered_set: super::super::rules::ip::index_ranges(ipv6_rules),
            dst_geoip: geoip_rules,
            r#final: final_rule,
            first_resolving_rule_id,
            no_resolve,
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIRECT: ActionHandle = ActionHandle(0);
    const PROXY: ActionHandle = ActionHandle(1);
    const REJECT: ActionHandle = ActionHandle(2);

    fn rules(lines: &[&str]) -> RuleSet {
        let map = BTreeMap::from([("direct", DIRECT), ("proxy", PROXY), ("reject", REJECT)]);
        RuleSet::load_quanx_filter(lines.iter().copied(), &map, None).unwrap()
    }

    #[test]
    fn indexed_geosite_in_rule_order() {
        let set = rules(&[
            "DOMAIN,mail.google.com,DIRECT",
            "GEOSITE,Google,PROXY",
            "GEOSITE,CN,DIRECT",
            "GEOIP,CN,DIRECT",
            "MATCH,REJECT",
        ]);
        let check = |d| set.r#match(None, None, None, Some(d), None);
        assert_eq!(check("MAIL.Google.com."), Some(DIRECT));
        assert_eq!(check("www.google.com"), Some(PROXY));
        assert_eq!(check("notgoogle.com"), Some(REJECT));
        assert_eq!(check("www.baidu.com"), Some(DIRECT));
        assert!(!set.should_resolve(None, "www.baidu.com", None));
    }
    #[test]
    fn preserve_priority_across_different_rule_types() {
        let set = rules(&[
            "DOMAIN,first.test,DIRECT",
            "DOMAIN-SUFFIX,blocked.test,REJECT",
            "DOMAIN,sub.blocked.test,DIRECT",
            "DOMAIN-KEYWORD,,direct",
            "FINAL,PROXY",
        ]);
        let lookup = |d| set.r#match(None, None, None, Some(d), None);
        assert_eq!(lookup("SUB.Blocked.Test."), Some(REJECT));
        assert_eq!(lookup("First.TEST"), Some(DIRECT));
        assert_eq!(lookup("notblocked.test"), Some(PROXY));
        let set = rules(&[
            "domain,a.test,direct",
            "ip-cidr,10.0.0.0/8,proxy",
            "domain,b.test,direct",
        ]);
        assert!(!set.should_resolve(None, "a.test", None));
        assert!(set.should_resolve(None, "b.test", None));
    }

    #[test]
    fn resolved_uses_every_answer_and_keeps_first_match_order() {
        let set = rules(&[
            "IP-CIDR,192.0.2.0/24,DIRECT,no-resolve",
            "DOMAIN-SUFFIX,skip.test,REJECT",
            "IP-CIDR6,2001:db8::/32,REJECT",
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "MATCH,PROXY",
        ]);
        let ips = ["192.0.2.1".parse().unwrap(), "10.1.2.3".parse().unwrap()];
        assert_eq!(set.match_resolved(&ips, &[], "test"), Some(DIRECT));
        assert_eq!(set.match_resolved(&ips[..1], &[], "test"), Some(PROXY));
        assert_eq!(
            set.match_resolved(&ips, &["2001:db8::1".parse().unwrap()], "test"),
            Some(REJECT)
        );
        assert_eq!(
            set.r#match(None, Some(ips[0]), None, None, None),
            Some(DIRECT)
        );
        assert_eq!(set.match_resolved(&ips, &[], "foo.skip.test"), Some(REJECT));
    }

    #[test]
    fn nested_cidrs_preserve_outer_range_and_file_order() {
        let set = rules(&[
            "ip-cidr,10.0.0.0/8,direct",
            "ip-cidr,10.0.1.0/24,reject",
            "ip6-cidr,2001:db8::/32,direct",
            "ip-cidr6,2001:db8:1::/48,reject",
            "final,proxy",
        ]);
        for ip in ["10.0.1.1", "10.2.3.4"] {
            assert_eq!(
                set.r#match(None, Some(ip.parse().unwrap()), None, None, None),
                Some(DIRECT)
            );
        }
        for ip in ["2001:db8:1::1", "2001:db8:2::1"] {
            assert_eq!(
                set.r#match(None, None, Some(ip.parse().unwrap()), None, None),
                Some(DIRECT)
            );
        }
    }

    #[test]
    fn custom_country_rule_uses_offline_database() {
        let set = rules(&["geoip,cn,DIRECT", "final,proxy"]);
        assert!(set.should_resolve(None, "dns.test", None));
        for (ip, expected) in [("223.5.5.5", DIRECT), ("8.8.8.8", PROXY)] {
            assert_eq!(
                set.r#match(
                    None,
                    Some(ip.parse().unwrap()),
                    None,
                    Some("dns.test"),
                    None
                ),
                Some(expected)
            );
        }
        let set = rules(&["geoip,cn,direct,no-resolve", "final,proxy"]);
        assert!(!set.should_resolve(None, "dns.test", None));
    }
}
