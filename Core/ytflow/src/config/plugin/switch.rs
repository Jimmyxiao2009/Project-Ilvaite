use serde::{Deserialize, Serialize};

use crate::config::factory::*;
use crate::config::*;
use crate::data::PluginId;

#[cfg_attr(not(feature = "plugins"), allow(dead_code))]
#[derive(Deserialize, Serialize)]
struct Choice<'a> {
    name: String,
    description: String,
    tcp_next: &'a str,
    udp_next: &'a str,
}

#[derive(Deserialize, Serialize)]
struct SwitchConfig<'a> {
    #[serde(borrow)]
    choices: Vec<Choice<'a>>,
}

#[cfg_attr(not(feature = "plugins"), allow(dead_code))]
pub struct SwitchFactory<'a> {
    config: SwitchConfig<'a>,
    plugin_id: Option<PluginId>,
}

impl<'de> SwitchFactory<'de> {
    pub(in super::super) fn parse(plugin: &'de Plugin) -> ConfigResult<ParsedPlugin<'de, Self>> {
        let Plugin {
            name, param, id, ..
        } = plugin;
        let config: SwitchConfig = parse_param(name, param)?;
        if config.choices.is_empty() || config.choices.len() > u32::MAX as usize {
            return Err(ConfigError::InvalidParam {
                plugin: name.clone(),
                field: "choices",
            });
        }
        Ok(ParsedPlugin {
            requires: config
                .choices
                .iter()
                .flat_map(|c| {
                    [
                        DemandDescriptor {
                            descriptor: c.tcp_next,
                            r#type: AccessPointType::STREAM_HANDLER,
                        },
                        DemandDescriptor {
                            descriptor: c.udp_next,
                            r#type: AccessPointType::DATAGRAM_SESSION_HANDLER,
                        },
                    ]
                })
                .collect(),
            provides: vec![
                ProvideDescriptor {
                    descriptor: name.to_string() + ".tcp",
                    r#type: AccessPointType::STREAM_HANDLER,
                },
                ProvideDescriptor {
                    descriptor: name.to_string() + ".udp",
                    r#type: AccessPointType::DATAGRAM_SESSION_HANDLER,
                },
            ],
            factory: SwitchFactory {
                config,
                plugin_id: *id,
            },
            resources: vec![],
        })
    }
}

impl<'de> Factory for SwitchFactory<'de> {
    #[cfg(feature = "plugins")]
    fn load(&mut self, plugin_name: String, set: &mut PartialPluginSet) -> LoadResult<()> {
        use arc_swap::ArcSwap;

        use crate::data::PluginCache;
        use crate::plugin::reject::RejectHandler;
        use crate::plugin::switch;
        use crate::plugin::switch::responder::PLUGIN_CACHE_KEY_LAST_SELECT;

        let db = set
            .db
            .ok_or_else(|| LoadError::DatabaseRequired {
                plugin: plugin_name.clone(),
            })?
            .clone();
        let cache = PluginCache::new(
            self.plugin_id.ok_or_else(|| LoadError::DatabaseRequired {
                plugin: plugin_name.clone(),
            })?,
            Some(db.clone()),
        );
        let last_choice_idx: u32 =
            if let Ok(Some(saved)) = cache.get::<String>(PLUGIN_CACHE_KEY_LAST_SELECT) {
                // Subscription IDs survive group reordering. A removed subscription
                // must never activate another subscription occupying the same slot.
                self.config
                    .choices
                    .iter()
                    .position(|c| c.name == saved)
                    .unwrap_or(1) as u32
            } else {
                let idx: u32 = cache
                    .get(PLUGIN_CACHE_KEY_LAST_SELECT)
                    .unwrap_or_default()
                    .unwrap_or_default();
                // A legacy number may identify OfflineCN, never a subscription.
                if self
                    .config
                    .choices
                    .get(idx as usize)
                    .is_some_and(|c| c.name.starts_with("Clash#"))
                {
                    1
                } else {
                    idx
                }
            };
        let mut choices = vec![];

        let switch = Arc::new_cyclic(|weak| {
            set.stream_handlers
                .insert(plugin_name.clone() + ".tcp", weak.clone() as _);
            set.datagram_handlers
                .insert(plugin_name.clone() + ".udp", weak.clone() as _);

            choices = self
                .config
                .choices
                .iter()
                .map(|c| {
                    let tcp_next =
                        match set.get_or_create_stream_handler(plugin_name.clone(), c.tcp_next) {
                            Ok(t) => t,
                            Err(e) => {
                                set.errors.push(e);
                                Arc::downgrade(&(Arc::new(RejectHandler)))
                            }
                        };
                    let udp_next =
                        match set.get_or_create_datagram_handler(plugin_name.clone(), c.udp_next) {
                            Ok(u) => u,
                            Err(e) => {
                                set.errors.push(e);
                                Arc::downgrade(&(Arc::new(RejectHandler)))
                            }
                        };

                    switch::Choice {
                        name: c.name.clone(),
                        description: c.description.clone(),
                        tcp_next,
                        udp_next,
                    }
                })
                .collect();

            // `parse` ensures that there is at least one choice
            let (last_choice_idx, last_choice) = match choices.get(last_choice_idx as usize) {
                Some(last_choice) => (last_choice_idx, last_choice),
                None => (0, &choices[0]),
            };

            switch::Switch {
                current_choice: ArcSwap::new(Arc::new(switch::CurrentChoice {
                    idx: last_choice_idx,
                    tcp_next: last_choice.tcp_next.clone(),
                    udp_next: last_choice.udp_next.clone(),
                })),
            }
        });

        let responder = switch::Responder {
            choices,
            switch: switch.clone(),
            cache,
            transaction: Default::default(),
        };

        set.fully_constructed
            .stream_handlers
            .insert(plugin_name.clone() + ".tcp", switch.clone());
        set.fully_constructed
            .datagram_handlers
            .insert(plugin_name.clone() + ".udp", switch);
        set.control_hub
            .create_plugin_control(plugin_name, "switch", responder);

        Ok(())
    }
}

// Extend only the phone's empty preset, in memory. Never replace user rules,
// renumber existing choices, or turn on direct routing during an upgrade.
pub fn add_phone_geoip(plugins: &mut Vec<Plugin>) -> bool {
    use super::rule_dispatcher::{Action, ResourceSource, RuleDispatcherConfig};
    use std::collections::BTreeMap;
    const NAME: &str = "ilvaite-phone-country";

    if plugins.iter().any(|p| p.name == NAME)
        || !plugins
            .iter()
            .any(|p| p.name == "phy" && p.plugin == "netif" && p.plugin_version == 0)
    {
        return false;
    }
    let Some(custom) = plugins.iter().find(|p| {
        p.name == "custom-rule-dispatcher" && p.plugin == "rule-dispatcher" && p.plugin_version == 0
    }) else {
        return false;
    };
    let Ok(rules) = parse_param::<RuleDispatcherConfig, _>(&custom.name, &custom.param) else {
        return false;
    };
    let ResourceSource::Literal {
        format: "quanx-filter",
        text,
    } = rules.source
    else {
        return false;
    };
    if text.iter().any(|line| !line.trim().is_empty())
        || rules.fallback.tcp != Some("proxy-forward.tcp")
        || rules.fallback.udp != Some("resolve-proxy.udp")
    {
        return false;
    }
    let Some(switch) = plugins
        .iter_mut()
        .find(|p| p.name == "rule-switch" && p.plugin == "switch" && p.plugin_version == 0)
    else {
        return false;
    };
    let Ok(mut config) = parse_param::<SwitchConfig, _>(&switch.name, &switch.param) else {
        return false;
    };
    let expected = [
        (
            "Rule",
            "custom-rule-dispatcher.tcp",
            "custom-rule-dispatcher.udp",
        ),
        ("Proxy", "proxy-forward.tcp", "resolve-proxy.udp"),
        ("Direct", "direct-forward.tcp", "resolve-local.udp"),
    ];
    if !config
        .choices
        .iter()
        .map(|c| (c.name.as_str(), c.tcp_next, c.udp_next))
        .eq(expected)
    {
        return false;
    }
    let action = |idx: usize| Action {
        tcp: Some(expected[idx].1),
        udp: Some(expected[idx].2),
        resolver: None,
    };
    let offline = RuleDispatcherConfig {
        source: ResourceSource::Key("ilvaite-geoip"),
        geoip: None,
        resolver: Some("phy.resolver"),
        actions: BTreeMap::from([("direct", action(2))]),
        rules: BTreeMap::from([("cn", "direct")]),
        fallback: action(1),
    };
    config.choices.push(Choice {
        name: "OfflineCN".into(),
        description: "CN direct via network DNS".into(),
        tcp_next: "ilvaite-phone-country.tcp",
        udp_next: "ilvaite-phone-country.udp",
    });
    let Ok(param) = cbor4ii::serde::to_vec(vec![], &offline) else {
        return false;
    };
    let Ok(updated) = cbor4ii::serde::to_vec(vec![], &config) else {
        return false;
    };
    switch.param = updated;
    plugins.push(Plugin {
        id: None,
        name: NAME.into(),
        plugin: "rule-dispatcher".into(),
        plugin_version: 0,
        param,
    });
    true
}

// Only direct / reject / selected-proxy actions are representable by the
// existing phone profile. Never silently drop one unknown rule or action.
pub fn phone_rules(
    lines: &[String],
    groups: &[crate::data::ClashGroup],
) -> Option<(Vec<String>, String)> {
    let mut output = vec![];
    let mut alias: Option<&str> = None;
    let mut terminal = false;
    let mut sites = 0;
    for line in lines {
        if terminal || line.chars().any(char::is_control) {
            return None;
        }
        let fields: Vec<_> = line.split(',').map(str::trim).collect();
        let kind = fields.first()?.to_ascii_uppercase();
        let (value, target, suffix) = match fields.as_slice() {
            [_, target] if kind == "MATCH" || kind == "FINAL" => {
                terminal = true;
                ("", *target, "")
            }
            [_, value, target] => (*value, *target, ""),
            [_, value, target, "no-resolve"]
                if matches!(kind.as_str(), "GEOIP" | "IP-CIDR" | "IP-CIDR6") =>
            {
                (*value, *target, ",no-resolve")
            }
            _ => return None,
        };
        let action = match target {
            "DIRECT" => "direct",
            "REJECT" => "reject",
            "PROXY" => "proxy",
            name if !name.is_empty() && groups.iter().filter(|g| g.name == name).count() == 1 => {
                if alias.is_some_and(|a| a != name) {
                    return None;
                }
                alias = Some(name);
                "proxy"
            }
            _ => return None,
        };
        if terminal {
            output.push(format!("final,{action}"));
            continue;
        }
        let valid = match kind.as_str() {
            "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" => {
                !value.is_empty()
                    && value.len() <= 253
                    && value.is_ascii()
                    && !value.contains([' ', '*', '/'])
            }
            "IP-CIDR" => value.parse::<cidr::Ipv4Cidr>().is_ok(),
            "IP-CIDR6" => value.parse::<cidr::Ipv6Cidr>().is_ok(),
            "GEOSITE" => {
                sites += 1;
                sites <= 64 && crate::plugin::rule_dispatcher::geosite::known(value)
            }
            "GEOIP" => value.len() == 2 && value.bytes().all(|b| b.is_ascii_alphabetic()),
            _ => false,
        };
        if !valid {
            return None;
        }
        output.push(format!("{kind},{value},{action}{suffix}"));
    }
    terminal.then(|| (output, alias.unwrap_or("PROXY").to_owned()))
}

/// Attach a separate, opt-in switch choice to a stock dynamic phone profile.
/// Existing custom rules and switch indices are left untouched.
pub fn add_phone_clash(
    plugins: &mut Vec<Plugin>,
    group: u32,
    created: &str,
    label: &str,
    lines: &[String],
    groups: &[crate::data::ClashGroup],
) -> bool {
    add_phone_clash_with_dns(plugins, group, created, label, lines, groups, None)
}

pub fn add_phone_clash_with_dns(
    plugins: &mut Vec<Plugin>,
    group: u32,
    created: &str,
    label: &str,
    lines: &[String],
    groups: &[crate::data::ClashGroup],
    dns: Option<&super::PhoneDns>,
) -> bool {
    use super::rule_dispatcher::{Action, ResourceSource, RuleDispatcherConfig};
    use std::collections::BTreeMap;
    let Some((lines, alias)) = phone_rules(lines, groups) else {
        return false;
    };
    if ![
        ("outbound", "dyn-outbound"),
        ("reject", "reject"),
        ("proxy-forward", "forward"),
        ("direct-forward", "forward"),
    ]
    .iter()
    .all(|(name, kind)| plugins.iter().any(|p| p.name == *name && p.plugin == *kind))
    {
        return false;
    }
    let mut name = format!("ilvaite-clash-{group}");
    let mut key = format!("Clash#{group}@{created}");
    let mut extra = Vec::new();
    let mut description = "DNS 沿用本机配置".to_owned();
    if let Some(dns) = dns {
        use std::hash::{Hash, Hasher};
        let mut hash = std::collections::hash_map::DefaultHasher::new();
        dns.servers.hash(&mut hash);
        dns.ipv6.hash(&mut hash);
        key.push_str(&format!("/dns-{:x}", hash.finish()));
        name.push_str("-subscription");
        if !plugins
            .iter()
            .any(|p| p.name == "phy" && p.plugin == "netif")
        {
            return false;
        }
        let Some(graph) = dns.plugins(&name) else {
            return false;
        };
        if graph
            .iter()
            .any(|n| plugins.iter().any(|p| p.name == n.name))
        {
            return false;
        }
        extra = graph;
        description = format!(
            "订阅 DNS 直连 · {}{}",
            dns.servers.join("、"),
            if dns.ipv6 { "" } else { " · 仅 A 查询" }
        );
    }
    if plugins.iter().any(|p| p.name == name) {
        return false;
    }
    let Some(base) = plugins
        .iter()
        .find(|p| p.name == "custom-rule-dispatcher" && p.plugin == "rule-dispatcher")
    else {
        return false;
    };
    let Ok(base) = parse_param::<RuleDispatcherConfig, _>(&base.name, &base.param) else {
        return false;
    };
    let resolver = if dns.is_some() {
        Some(format!("{name}-dns.resolver"))
    } else {
        base.resolver.map(str::to_owned)
    };
    let Some(switch) = plugins
        .iter_mut()
        .find(|p| p.name == "rule-switch" && p.plugin == "switch" && p.plugin_version == 0)
    else {
        return false;
    };
    let Ok(mut config) = parse_param::<SwitchConfig, _>(&switch.name, &switch.param) else {
        return false;
    };
    if config
        .choices
        .get(1)
        .map(|c| (c.name.as_str(), c.tcp_next, c.udp_next))
        != Some(("Proxy", "proxy-forward.tcp", "resolve-proxy.udp"))
        || config
            .choices
            .get(2)
            .map(|c| (c.name.as_str(), c.tcp_next, c.udp_next))
            != Some(("Direct", "direct-forward.tcp", "resolve-local.udp"))
    {
        return false;
    }
    let action = |tcp, udp| Action {
        tcp: Some(tcp),
        udp: Some(udp),
        resolver: None,
    };
    let direct_tcp = format!("{name}-direct.tcp");
    let direct_udp = format!("{name}-direct.udp");
    let proxy_udp = format!("{name}-proxy.udp");
    let proxy = action(
        "proxy-forward.tcp",
        if dns.is_some() {
            &proxy_udp
        } else {
            "resolve-proxy.udp"
        },
    );
    let direct = if dns.is_some() {
        action(&direct_tcp, &direct_udp)
    } else {
        action("direct-forward.tcp", "resolve-local.udp")
    };
    let dispatcher = RuleDispatcherConfig {
        resolver: resolver.as_deref(),
        source: ResourceSource::Literal {
            format: "quanx-filter",
            text: lines.into_iter().map(Into::into).collect(),
        },
        geoip: None,
        actions: BTreeMap::from([
            ("proxy", proxy.clone()),
            ("direct", direct),
            ("reject", action("reject.tcp", "reject.udp")),
        ]),
        rules: BTreeMap::from([
            ("direct", "direct"),
            ("proxy", "proxy"),
            ("reject", "reject"),
        ]),
        fallback: proxy,
    };
    let tcp = format!("{name}.tcp");
    let udp = format!("{name}.udp");
    let clean = |s: &str| {
        s.chars()
            .filter(|ch| {
                !ch.is_control() && !matches!(ch,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
            })
            .take(48)
            .collect::<String>()
    };
    config.choices.push(Choice {
        name: key,
        description: format!(
            "{} · {} 使用当前节点，{description}",
            clean(label),
            clean(&alias)
        ),
        tcp_next: &tcp,
        udp_next: &udp,
    });
    let Ok(param) = cbor4ii::serde::to_vec(vec![], &dispatcher) else {
        return false;
    };
    let Ok(updated) = cbor4ii::serde::to_vec(vec![], &config) else {
        return false;
    };
    switch.param = updated;
    plugins.extend(extra);
    plugins.push(Plugin {
        id: None,
        name,
        plugin: "rule-dispatcher".into(),
        plugin_version: 0,
        param,
    });
    true
}

#[cfg(test)]
mod phone_tests {
    use super::super::rule_dispatcher::{
        Action, ResourceSource, RuleDispatcherConfig, RuleDispatcherFactory,
    };
    use super::*;

    fn preset(text: &str) -> Vec<Plugin> {
        let make = |name: &str, kind: &str, param| Plugin {
            id: None,
            name: name.into(),
            plugin: kind.into(),
            plugin_version: 0,
            param,
        };
        let rules = RuleDispatcherConfig {
            resolver: Some("doh-resolver.resolver"),
            source: ResourceSource::Literal {
                format: "quanx-filter",
                text: vec![text.into()],
            },
            geoip: None,
            actions: Default::default(),
            rules: Default::default(),
            fallback: Action {
                tcp: Some("proxy-forward.tcp"),
                udp: Some("resolve-proxy.udp"),
                resolver: None,
            },
        };
        let switch = SwitchConfig {
            choices: [
                (
                    "Rule",
                    "custom-rule-dispatcher.tcp",
                    "custom-rule-dispatcher.udp",
                ),
                ("Proxy", "proxy-forward.tcp", "resolve-proxy.udp"),
                ("Direct", "direct-forward.tcp", "resolve-local.udp"),
            ]
            .into_iter()
            .map(|(name, tcp_next, udp_next)| Choice {
                name: name.into(),
                description: String::new(),
                tcp_next,
                udp_next,
            })
            .collect(),
        };
        vec![
            make("phy", "netif", vec![]),
            make(
                "custom-rule-dispatcher",
                "rule-dispatcher",
                cbor4ii::serde::to_vec(vec![], &rules).unwrap(),
            ),
            make(
                "rule-switch",
                "switch",
                cbor4ii::serde::to_vec(vec![], &switch).unwrap(),
            ),
        ]
    }

    #[test]
    fn append_only_to_empty_phone_preset() {
        let mut p = preset("");
        assert!(add_phone_geoip(&mut p));
        assert!(!add_phone_geoip(&mut p));
        let s = SwitchFactory::parse(&p[2]).unwrap().factory.config;
        assert_eq!(
            s.choices
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>(),
            ["Rule", "Proxy", "Direct", "OfflineCN"]
        );
        assert_eq!(s.choices[3].tcp_next, "ilvaite-phone-country.tcp");
        assert_eq!(s.choices[3].udp_next, "ilvaite-phone-country.udp");
        let parsed = RuleDispatcherFactory::parse(&p[3]).unwrap();
        assert!(parsed.resources.is_empty());
        let r: RuleDispatcherConfig = parse_param(&p[3].name, &p[3].param).unwrap();
        assert_eq!(r.resolver, Some("phy.resolver"));
        assert_eq!(r.rules["cn"], "direct");
        assert_eq!(r.actions["direct"].tcp, Some("direct-forward.tcp"));
        assert_eq!(r.actions["direct"].udp, Some("resolve-local.udp"));
        assert_eq!(r.fallback.tcp, Some("proxy-forward.tcp"));
        assert_eq!(r.fallback.udp, Some("resolve-proxy.udp"));
    }

    #[test]
    fn subscription_choice_is_atomic_and_preserves_the_default() {
        let mut p = preset("");
        for (name, kind) in [
            ("outbound", "dyn-outbound"),
            ("reject", "reject"),
            ("proxy-forward", "forward"),
            ("direct-forward", "forward"),
        ] {
            p.push(Plugin {
                id: None,
                name: name.into(),
                plugin: kind.into(),
                plugin_version: 0,
                param: vec![],
            });
        }
        let old = p[2].param.clone();
        for invalid in [
            "GEOSITE,unknown-test-category,DIRECT",
            "RULE-SET,remote,DIRECT",
            "IP-CIDR,broken,DIRECT",
            "DOMAIN,test,missing",
            "MATCH,DIRECT\n",
        ] {
            assert!(!add_phone_clash(
                &mut p,
                9,
                "date",
                "test",
                &[invalid.into(), "MATCH,PROXY".into()],
                &[]
            ));
            assert_eq!(old, p[2].param);
        }
        let lines = [
            "GEOSITE,cn,DIRECT",
            "DOMAIN-SUFFIX,test,DIRECT",
            "DOMAIN-KEYWORD,ads,REJECT",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "GEOIP,CN,DIRECT",
            "MATCH,PROXY",
        ]
        .map(String::from);
        assert!(add_phone_clash(&mut p, 9, "date", "test", &lines, &[]));
        assert!(!add_phone_clash(&mut p, 9, "date", "test", &lines, &[]));
        let parsed = SwitchFactory::parse(&p[2]).unwrap().factory.config;
        assert_eq!(parsed.choices[3].name, "Clash#9@date");
        let last = p.last().unwrap();
        RuleDispatcherFactory::parse(last).unwrap();
        let r: RuleDispatcherConfig = parse_param(&last.name, &last.param).unwrap();
        assert_eq!(r.actions["direct"].udp, Some("resolve-local.udp"));
        assert_eq!(r.actions["proxy"].tcp, Some("proxy-forward.tcp"));
        assert_eq!(r.resolver, Some("doh-resolver.resolver"));
        p.push(Plugin {
            id: None,
            name: "phy".into(),
            plugin: "netif".into(),
            plugin_version: 0,
            param: vec![],
        });
        let dns = super::super::PhoneDns {
            servers: vec!["1.1.1.1".into()],
            ipv6: false,
        };
        assert!(add_phone_clash_with_dns(
            &mut p,
            9,
            "date",
            "test",
            &lines,
            &[],
            Some(&dns)
        ));
        let last = p.last().unwrap();
        let r: RuleDispatcherConfig = parse_param(&last.name, &last.param).unwrap();
        assert_eq!(
            r.resolver,
            Some("ilvaite-clash-9-subscription-dns.resolver")
        );
        assert_eq!(
            r.actions["direct"].tcp,
            Some("ilvaite-clash-9-subscription-direct.tcp")
        );
        assert_eq!(
            r.actions["proxy"].udp,
            Some("ilvaite-clash-9-subscription-proxy.udp")
        );
        let parsed = SwitchFactory::parse(&p[2]).unwrap().factory.config;
        assert!(parsed.choices[4].name.starts_with("Clash#9@date/dns-"));
    }

    #[test]
    fn custom_profiles_are_preserved() {
        let mut p = preset("domain,example.com,reject");
        let original = p[2].param.clone();
        assert!(!add_phone_geoip(&mut p));
        assert_eq!(p[2].param, original);
        let mut p = preset("");
        p[2].plugin_version = 1;
        assert!(!add_phone_geoip(&mut p));
    }
}
