use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Range;

use aho_corasick::AhoCorasick;
use cidr::{Ipv4Cidr, Ipv6Cidr};
use regex::bytes::RegexSet;

use super::{rules, ActionHandle, RuleHandle, RuleId};

fn reduce_rules(it: impl Iterator<Item = RuleHandle>) -> Option<RuleHandle> {
    it.min_by_key(|r| r.rule_id())
}

pub(super) type IdRangeHandle = (Range<usize>, RuleHandle);

pub(super) struct RuleMappedRegexSet {
    pub(super) handle_map: Vec<IdRangeHandle>,
    pub(super) regex_set: RegexSet,
}

pub(super) struct RuleMappedAhoCorasick {
    pub(super) handle_map: Vec<IdRangeHandle>,
    pub(super) ac: AhoCorasick,
}

#[derive(Default)]
pub struct RuleSet {
    pub(super) sites: Vec<super::geosite::Site>,
    pub(super) dst_domain_regex: Option<RuleMappedRegexSet>,
    pub(super) dst_domain_full: Option<RuleMappedAhoCorasick>,
    pub(super) dst_domain_sub: Option<RuleMappedAhoCorasick>,
    pub(super) dst_domain_keyword: Option<RuleMappedAhoCorasick>,
    // A mixed DNS answer must not send an unmatched address to the direct exit.
    pub(super) offline_country_only: bool,
    pub(super) dst_geoip: Option<rules::GeoIpSet>,
    pub(super) dst_ipv4_ordered_set: Vec<(Ipv4Cidr, RuleHandle, Ipv4Addr)>,
    pub(super) dst_ipv6_ordered_set: Vec<(Ipv6Cidr, RuleHandle, Ipv6Addr)>,
    pub(super) r#final: Option<RuleHandle>,
    pub(super) first_resolving_rule_id: Option<RuleId>,
    pub(super) no_resolve: Vec<RuleId>,
}

impl RuleSet {
    pub fn should_resolve(
        &self,
        _src: Option<SocketAddr>,
        dst_domain: &str,
        _dst_port: Option<u16>,
    ) -> bool {
        match (
            self.first_resolving_rule_id,
            reduce_rules(self.match_domain_impl(dst_domain).chain(self.r#final)),
        ) {
            (None, _) => false,
            (Some(_), None) => true,
            (Some(first_resolving_id), Some(rule)) => rule.rule_id() >= first_resolving_id,
        }
    }
    // Resolve once for the complete ordered rule set. A later address can
    // satisfy an earlier rule. No-resolve entries apply to literal IPs only.
    pub(super) fn match_resolved(
        &self,
        v4: &[Ipv4Addr],
        v6: &[Ipv6Addr],
        domain: &str,
    ) -> Option<ActionHandle> {
        let ips = v4
            .iter()
            .flat_map(|ip| self.match_ipv4_impl(*ip))
            .chain(v6.iter().flat_map(|ip| self.match_ipv6_impl(*ip)));
        let geo = self.dst_geoip.iter().flat_map(|db| {
            v4.iter()
                .map(|ip| std::net::IpAddr::V4(*ip))
                .chain(v6.iter().map(|ip| std::net::IpAddr::V6(*ip)))
                .flat_map(move |ip| db.query(ip))
        });
        let resolved = ips
            .chain(geo)
            .filter(|r| self.no_resolve.binary_search(&r.rule_id()).is_err());
        reduce_rules(
            self.match_domain_impl(domain)
                .chain(resolved)
                .chain(self.r#final),
        )
        .map(|r| r.action())
    }

    pub fn r#match(
        &self,
        _src: Option<SocketAddr>,
        dst_ip_v4: Option<Ipv4Addr>,
        dst_ip_v6: Option<Ipv6Addr>,
        dst_domain: Option<&str>,
        _dst_port: Option<u16>,
    ) -> Option<ActionHandle> {
        if let Some(domain) = dst_domain {
            if dst_ip_v4.is_some() || dst_ip_v6.is_some() {
                return self.match_resolved(dst_ip_v4.as_slice(), dst_ip_v6.as_slice(), domain);
            }
        }
        let domain_res = reduce_rules(
            dst_domain
                .into_iter()
                .flat_map(|domain| self.match_domain_impl(domain)),
        );
        let v4_res = dst_ip_v4.and_then(|ip| {
            let ip_it = self.match_ipv4_impl(ip);
            let geoip_it = self
                .dst_geoip
                .as_ref()
                .into_iter()
                .flat_map(|geoip| geoip.query(ip.into()));
            reduce_rules(ip_it.chain(geoip_it))
        });
        let v6_res = dst_ip_v6.and_then(|ip| {
            let ip_it = self.match_ipv6_impl(ip);
            let geoip_it = self
                .dst_geoip
                .as_ref()
                .into_iter()
                .flat_map(|geoip| geoip.query(ip.into()));
            reduce_rules(ip_it.chain(geoip_it))
        });
        let final_res = reduce_rules(
            v4_res
                .into_iter()
                .chain(v6_res)
                .chain(domain_res)
                .chain(self.r#final),
        );
        final_res.map(|r| r.action())
    }
}
