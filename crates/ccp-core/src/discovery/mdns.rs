//! The multicast DNS daemon (`mdns-sd`), desktop and Android only.
//!
//! The host name in our records is the instance name itself
//! (`cc-<tag>.local.`), so the record never carries the computer's real name.

use mdns_sd::{Receiver, ServiceDaemon, ServiceEvent, ServiceInfo, TxtProperty};

use super::RawRecord;
use super::crypto::SERVICE_TYPE;
use crate::error::{EngineError, Result, code};

fn unavailable(what: &str) -> EngineError {
    EngineError::new(code::DISCOVERY_UNAVAILABLE, format!("mDNS {what} failed"))
}

/// One daemon per engine, created on first use.
#[derive(Default)]
pub struct Mdns {
    daemon: Option<ServiceDaemon>,
}

impl std::fmt::Debug for Mdns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mdns").field("running", &self.daemon.is_some()).finish()
    }
}

/// What the browser reports.
pub enum Browsed {
    Resolved(RawRecord),
    Removed(String),
}

impl Mdns {
    fn daemon(&mut self) -> Result<ServiceDaemon> {
        if let Some(d) = &self.daemon {
            return Ok(d.clone());
        }
        let d = ServiceDaemon::new().map_err(|_| unavailable("start"))?;
        self.daemon = Some(d.clone());
        Ok(d)
    }

    /// Advertises `instance` on `port` with `txt`; returns the full name.
    pub fn register(&mut self, instance: &str, port: u16, txt: Vec<(String, String)>) -> Result<String> {
        let props: Vec<TxtProperty> = txt.into_iter().map(TxtProperty::from).collect();
        let info = ServiceInfo::new(SERVICE_TYPE, instance, &format!("{instance}.local."), "", port, props)
            .map_err(|_| unavailable("record"))?
            .enable_addr_auto();
        let fullname = info.get_fullname().to_owned();
        self.daemon()?.register(info).map_err(|_| unavailable("register"))?;
        Ok(fullname)
    }

    pub fn unregister(&mut self, fullname: &str) {
        if let Some(d) = &self.daemon {
            let _ = d.unregister(fullname);
        }
    }

    /// Starts browsing; the receiver yields what is found and removed.
    pub fn browse(&mut self) -> Result<Receiver<ServiceEvent>> {
        self.daemon()?.browse(SERVICE_TYPE).map_err(|_| unavailable("browse"))
    }

    pub fn stop_browse(&mut self) {
        if let Some(d) = &self.daemon {
            let _ = d.stop_browse(SERVICE_TYPE);
        }
    }

    pub fn shutdown(&mut self) {
        if let Some(d) = self.daemon.take() {
            let _ = d.shutdown();
        }
    }
}

/// A daemon event as a record or a removal; `None` for the rest.
pub fn browsed(event: ServiceEvent) -> Option<Browsed> {
    match event {
        ServiceEvent::ServiceResolved(svc) => {
            let txt = svc
                .txt_properties
                .iter()
                .take(16)
                .map(|p| (p.key().to_ascii_lowercase(), p.val_str().to_owned()))
                .fold(std::collections::HashMap::new(), |mut m, (k, v)| {
                    m.entry(k).or_insert(v);
                    m
                });
            Some(Browsed::Resolved(RawRecord {
                instance: svc.fullname.clone(),
                txt,
                ips: svc.addresses.iter().map(|a| a.to_ip_addr()).collect(),
                port: svc.port,
            }))
        }
        ServiceEvent::ServiceRemoved(_, fullname) => Some(Browsed::Removed(fullname)),
        _ => None,
    }
}
