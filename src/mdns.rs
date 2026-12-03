//! iroh local-network discovery, filtered to this endpoint's real sockets.
//!
//! iroh-mdns-address-lookup advertises every address iroh publishes. That
//! includes the external address a router's port mapping reports, which is
//! useless to a peer on the same LAN (and on double NAT, unreachable). Keep
//! only the ports of the endpoint's actual bound sockets; relays still pass.

use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use iroh::Endpoint;
use iroh::address_lookup::AddrFilter;
use iroh_mdns_address_lookup::{MdnsAddressLookup, MdnsAddressLookupBuilder};

/// Shared allowlist of the endpoint's bound UDP ports, read by the mDNS
/// publisher filter after the endpoint exists.
#[derive(Clone, Default)]
pub struct AdvertisedPorts(Arc<Mutex<HashSet<u16>>>);

impl AdvertisedPorts {
    /// An empty allowlist (no filtering until update runs).
    pub fn new() -> Self {
        Self::default()
    }

    /// An mDNS lookup builder that advertises only this object's ports.
    pub fn lookup(&self) -> MdnsAddressLookupBuilder {
        let allowed = self.0.clone();
        let filter = AddrFilter::new(move |addrs| {
            let ports = allowed
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if ports.is_empty() {
                return Cow::Borrowed(addrs);
            }
            Cow::Owned(
                addrs
                    .iter()
                    .filter(|addr| match addr {
                        iroh::TransportAddr::Ip(socket) => ports.contains(&socket.port()),
                        _ => true,
                    })
                    .cloned()
                    .collect(),
            )
        });
        MdnsAddressLookup::builder().addr_filter(filter)
    }

    /// Record the ports iroh actually bound. Called immediately after bind, so
    /// the first publish already sees them.
    pub fn update(&self, endpoint: &Endpoint) {
        let ports = endpoint
            .bound_sockets()
            .into_iter()
            .map(|socket| socket.port())
            .collect();
        *self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = ports;
    }
}
