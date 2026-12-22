use serde::Deserialize;

use crate::config::factory::*;
use crate::config::*;

#[cfg_attr(not(feature = "plugins"), allow(dead_code))]
#[derive(Clone, Deserialize)]
pub struct VlessFactory<'a> {
    user_id: &'a str,
    require_tls: bool,
    #[serde(default)]
    xudp: bool,
    tcp_next: &'a str,
}

impl<'de> VlessFactory<'de> {
    pub(in super::super) fn parse(plugin: &'de Plugin) -> ConfigResult<ParsedPlugin<'de, Self>> {
        let Plugin { name, param, .. } = plugin;
        let config: Self = parse_param(name, param)?;
        if !matches!(uuid::Uuid::parse_str(config.user_id), Ok(id) if !id.is_nil()) {
            return Err(ConfigError::InvalidParam {
                plugin: name.clone(),
                field: "user_id",
            });
        }
        Ok(ParsedPlugin {
            factory: config.clone(),
            requires: vec![Descriptor {
                descriptor: config.tcp_next,
                r#type: AccessPointType::STREAM_OUTBOUND_FACTORY,
            }],
            provides: vec![
                Descriptor {
                    descriptor: name.to_string() + ".tcp",
                    r#type: AccessPointType::STREAM_OUTBOUND_FACTORY,
                },
                Descriptor {
                    descriptor: name.to_string() + ".udp",
                    r#type: AccessPointType::DATAGRAM_SESSION_FACTORY,
                },
            ],
            resources: vec![],
        })
    }
}

impl<'de> Factory for VlessFactory<'de> {
    #[cfg(feature = "plugins")]
    fn load(&mut self, plugin_name: String, set: &mut PartialPluginSet) -> LoadResult<()> {
        use crate::plugin::null::Null;
        use crate::plugin::vless;

        let factory = Arc::new_cyclic(|weak| {
            set.stream_outbounds
                .insert(plugin_name.clone() + ".tcp", weak.clone() as _);
            set.datagram_outbounds
                .insert(plugin_name.clone() + ".udp", weak.clone() as _);
            let tcp_next =
                match set.get_or_create_stream_outbound(plugin_name.clone(), self.tcp_next) {
                    Ok(t) => t,
                    Err(e) => {
                        set.errors.push(e);
                        Arc::downgrade(&(Arc::new(Null) as _))
                    }
                };
            vless::VlessOutbound {
                id: *uuid::Uuid::parse_str(self.user_id)
                    .expect("validated UUID")
                    .as_bytes(),
                require_tls: self.require_tls,
                xudp: self.xudp,
                next: tcp_next,
            }
        });
        set.fully_constructed
            .datagram_outbounds
            .insert(plugin_name.clone() + ".udp", factory.clone());
        set.fully_constructed
            .stream_outbounds
            .insert(plugin_name + ".tcp", factory);
        Ok(())
    }
}
