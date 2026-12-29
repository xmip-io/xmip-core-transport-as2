//! How an AS2 Location is built from what it is configured with: the
//! declaration, [`crate::declaration`], which [`As2Transport`] reads its
//! settings through (ADR-0064, amendments 2026-09-26 and 2026-11-26).

use std::sync::Arc;

use transport::Configured;
use transport::configured::Keeping;
use transport::error::Result;
use xcore::settings::Settings;

use crate::{As2Transport, declaration};

impl Configured for As2Transport {
    const SETTINGS: &'static Settings = declaration::SETTINGS;
    const SCHEMES: &'static [&'static str] = declaration::SCHEMES;

    /// The whole address: its scheme says whether TLS guards the endpoint.
    fn own_terms(address: &str) -> &str {
        address
    }

    fn timeout_kept(&mut self) -> Option<&mut dyn transport::configured::TimeoutKept> {
        Some(&mut self.timeout)
    }

    fn configured(address: &str, settings: &xcore::settings::Read) -> Result<Self> {
        // Unsigned until the Location's secret supplies the certificate.
        Ok(Self::new(
            address,
            settings.text("as2_id"),
            settings.optional_text("to_party_id").unwrap_or_default(),
        ))
    }

    /// The listener every receive takes from, bound where a Receive
    /// Location listens ([`As2Transport::bind`]), and each caller's turn on
    /// it.
    const KEPT: Option<Keeping<Self>> = Some(Keeping {
        kept: |me| &me.inbound,
        kept_mut: |me| &mut me.inbound,
        bind: Self::bind,
    });

    /// A Receive Location entered in a scheme that asks for TLS answered by
    /// the node's guard (`Inbound::guarded_by`).
    #[cfg(feature = "tls")]
    fn guarded_by(mut self, guard: Option<&transport::Guard>) -> Result<Self> {
        self.inbound = self
            .inbound
            .guarded_by(&self.endpoint, &crate::SCHEMES, guard);
        Ok(self)
    }

    /// Each caller's turn on a Receive Location, and an HTTP/2 peer's frames
    /// in a span both ways, counted on `clock`.
    fn timed_by(mut self, clock: &Arc<dyn xcore::Clock>) -> Self {
        self.inbound = self.inbound.timed_by(clock);
        self.connections = self.connections.timed_by(clock);
        self
    }
}
