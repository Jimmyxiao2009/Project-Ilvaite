use std::net::{Ipv4Addr, Ipv6Addr};

use cidr::Cidr;

use super::super::{RuleHandle, RuleSet};

// Sort by network start and index the largest end seen so far. Raw ends
// are not monotone when a subnet is nested inside an earlier network.
pub(in super::super) fn index_ranges<A: cidr::Address>(
    rules: Vec<(A::Cidr, RuleHandle)>,
) -> Vec<(A::Cidr, RuleHandle, A)> {
    let mut end: Option<A> = None;
    rules
        .into_iter()
        .map(|(cidr, rule)| {
            let last = cidr.last_address();
            let max = end.map_or(last, |prev| prev.max(last));
            end = Some(max);
            (cidr, rule, max)
        })
        .collect()
}

fn match_ip_rules<'a, A: cidr::Address + 'a>(
    set: &'a [(A::Cidr, RuleHandle, A)],
    ip: A,
) -> impl Iterator<Item = RuleHandle> + 'a {
    let idx = set.partition_point(|(_, _, max)| ip > *max);
    set[idx..]
        .iter()
        .take_while(move |(cidr, _, _)| ip >= cidr.first_address())
        .filter(move |(cidr, _, _)| ip <= cidr.last_address())
        .map(|(_, rule, _)| *rule)
}

impl RuleSet {
    pub(in super::super) fn match_ipv4_impl(
        &self,
        ip: Ipv4Addr,
    ) -> impl Iterator<Item = RuleHandle> + '_ {
        match_ip_rules(&self.dst_ipv4_ordered_set, ip)
    }
    pub(in super::super) fn match_ipv6_impl(
        &self,
        ip: Ipv6Addr,
    ) -> impl Iterator<Item = RuleHandle> + '_ {
        match_ip_rules(&self.dst_ipv6_ordered_set, ip)
    }
}
