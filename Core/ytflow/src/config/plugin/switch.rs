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
        let last_choice_idx: u32 = cache
            .get(PLUGIN_CACHE_KEY_LAST_SELECT)
            .unwrap_or_default()
            .unwrap_or_default();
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
