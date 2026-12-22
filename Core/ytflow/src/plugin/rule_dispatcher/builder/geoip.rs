use itertools::Itertools;

use super::super::rules::geoip::CountryData;
use super::*;

impl RuleSet {
    pub fn build_dst_geoip_rule(
        code_action_mapping: impl Iterator<Item = (String, ActionHandle)>,
        geoip_db: Arc<[u8]>,
    ) -> Option<Self> {
        Self::country_rules(code_action_mapping, CountryData::Shared(geoip_db))
    }

    pub(crate) fn embedded_country(
        mapping: impl Iterator<Item = (String, ActionHandle)>,
    ) -> Option<Self> {
        let mut rules = Self::country_rules(mapping, CountryData::Embedded)?;
        rules.offline_country_only = true;
        Some(rules)
    }

    fn country_rules(
        code_action_mapping: impl Iterator<Item = (String, ActionHandle)>,
        geoip_db: CountryData,
    ) -> Option<Self> {
        let rule_id = 1;

        Some(Self {
            dst_geoip: Some(GeoIpSet {
                iso_code_rule: code_action_mapping
                    .map(|(mut code, action)| {
                        code.make_ascii_uppercase();
                        (code, RuleHandle::new(action, rule_id))
                    })
                    .dedup_by(|(code1, _), (code2, _)| code1 == code2)
                    .collect(),
                geoip_reader: maxminddb::Reader::from_source(geoip_db).ok()?,
            }),
            first_resolving_rule_id: Some(rule_id),
            ..Default::default()
        })
    }
}

#[test]
fn offline_country_routing() {
    let set = RuleSet::embedded_country([("cn".into(), ActionHandle(3))].into_iter()).unwrap();
    let lookup = |addr: &str| {
        set.dst_geoip
            .as_ref()
            .unwrap()
            .query(addr.parse().unwrap())
            .next()
            .map(|r| r.action())
    };
    for ip in ["223.5.5.5", "2400:3200::1"] {
        assert_eq!(lookup(ip), Some(ActionHandle(3)));
    }
    for ip in ["8.8.8.8", "2001:4860:4860::8888", "127.0.0.1"] {
        assert_eq!(lookup(ip), None);
    }
}
