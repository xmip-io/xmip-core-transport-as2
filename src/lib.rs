#![forbid(unsafe_code)]
// A Party's bytes are read with checked arithmetic and checked indexing.
#![cfg_attr(
    not(test),
    warn(clippy::arithmetic_side_effects, clippy::indexing_slicing)
)]

//! Streams that arrive as AS2 messages. One message is one Stream, the
//! Party ids and the message id kept beside it.
//!
//! AS2 is EDI over HTTP, RFC 4130: a POST carrying the payload as its body
//! and the Parties in `AS2-From` and `AS2-To`, answered with a Message
//! Disposition Notification that carries the MIC of what arrived — the
//! receipt a Party keeps as proof of delivery. A Receive Location listens
//! for Parties and answers each message with its MDN; a Send Location posts
//! to a Party and reads the MDN back on the same connection, refusing the
//! send where the receipt is missing, says anything but processed, or names
//! a MIC other than the one computed here.
//!
//! S/MIME signing and encryption need a certificate. The envelope and the
//! MDN are here; the signer is a [`Signer`] that
//! `xmip-core-authenticate-certificate` supplies, and without one the
//! exchange is [`Unsigned`] — two Xmip nodes on one wire, or a Party's test
//! bench. The http technology carries the request, the answer and the
//! endpoint; TLS is its `tls` feature (ADR-0033).
//!
//! The origin URI carries what the headers knew:
//! `as2://peer/path?from=Buyer&message-id=1.2@buyer`.
//!
//! **Built with its `declaration` feature alone** the crate is
//! [`declaration`].

#[cfg(feature = "declaration")]
pub mod declaration;
#[cfg(feature = "default")]
pub mod loopback;
#[cfg(feature = "default")]
pub mod mdn;
#[cfg(feature = "default")]
pub mod message;
#[cfg(feature = "default")]
mod receipt;
#[cfg(feature = "default")]
pub mod signer;

#[cfg(feature = "default")]
use std::{net::SocketAddr, net::TcpListener, sync::Arc, time::Duration};

#[cfg(feature = "default")]
use http::{endpoint::Connections, endpoint::Offer, inbound::Heard, inbound::Inbound, server};
#[cfg(feature = "default")]
pub use mdn::Mdn;
#[cfg(feature = "default")]
pub use message::Message;
#[cfg(feature = "default")]
use net::http::{Request, Response};
#[cfg(feature = "default")]
use net::{Endpoint, Schemes};
#[cfg(feature = "default")]
pub use signer::{Entity, Signer, Unsigned};
#[cfg(feature = "default")]
use transport::error::{Result, TransportError, protocol_error};
#[cfg(feature = "default")]
use transport::{
    Acknowledgement, Arrived, Configured, Directions, Taken, Transport, Verdict,
    configured::Keeping,
};
#[cfg(feature = "default")]
use xcore::settings::Settings;

#[cfg(feature = "default")]
use crate::receipt::Receipt;

/// A message heard: its origin, its entity's body unwrapped, the receipt
/// it earns, and what the request said of its sender.
#[cfg(feature = "default")]
type Held = (String, Vec<u8>, Receipt, server::Sender, (String, String));

/// What a POST that is not this Party's AS2 message is answered: `503`
/// where saying it again may succeed, `400` where it will not.
#[cfg(feature = "default")]
fn refusal(error: &TransportError) -> Response {
    let status = if error.retryable { 503 } else { 400 };
    Response::new(status).body(error.message.as_bytes())
}

#[cfg(feature = "default")]
pub struct As2Transport {
    /// The Party's endpoint to send to, or the address to listen at.
    endpoint: String,
    me: String,
    party: String,
    /// Shared with each arrival's acknowledgement, which signs its MDN.
    signer: Arc<dyn Signer>,
    timeout: Option<Duration>,
    /// The connections kept to Parties' endpoints.
    connections: Connections,
    /// The listener a Receive Location keeps, and Parties' connections.
    inbound: Inbound,
}

/// The Parties, where, and what is kept: a signer has nothing to show.
#[cfg(feature = "default")]
impl std::fmt::Debug for As2Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("As2Transport")
            .field("endpoint", &self.endpoint)
            .field("me", &self.me)
            .field("party", &self.party)
            .field("micalg", &self.signer.micalg())
            .field("timeout", &self.timeout)
            .field("connections", &self.connections)
            .field("inbound", &self.inbound)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "default")]
impl As2Transport {
    /// Speak as Party `me` to Party `party` at `endpoint` —
    /// `http://host:port/as2` or `as2://host:port/as2` — unsigned until
    /// [`Self::signing_with`].
    #[must_use]
    pub fn new(endpoint: impl Into<String>, me: &str, party: &str) -> Self {
        Self {
            endpoint: endpoint.into(),
            me: me.to_string(),
            party: party.to_string(),
            signer: Arc::new(Unsigned),
            timeout: None,
            connections: Connections::new(),
            inbound: Inbound::new(),
        }
    }

    /// Sign and seal with this, and verify with it.
    #[must_use]
    pub fn signing_with(mut self, signer: impl Signer + 'static) -> Self {
        self.signer = Arc::new(signer);
        self
    }

    /// Bind at the endpoint's authority as the far end Parties post to,
    /// in the clear, and report the address actually assigned: `as2s://`
    /// is refused as asking for TLS (`http::server::listen`).
    ///
    /// # Errors
    /// Where the address asks for TLS, is taken, malformed, or not
    /// permitted.
    pub fn bind(&self) -> Result<(TcpListener, String)> {
        self.require_verifier()?;
        server::listen(&self.endpoint, &SCHEMES)
    }

    fn require_verifier(&self) -> Result<()> {
        if cfg!(test) || self.signer.verifies_inbound() {
            Ok(())
        } else {
            Err(protocol_error("inbound AS2 requires a signature verifier"))
        }
    }

    /// Accept one message on an already-bound listener and answer its MDN
    /// at once: what a far end does, which holds what it took whole.
    ///
    /// # Errors
    /// Where the connection broke, the POST is not an AS2 message, or it
    /// was addressed to some other Party — each answered with the status
    /// that says so before the error is returned.
    pub fn accept_one(&self, listener: &TcpListener) -> Result<Taken> {
        self.require_verifier()?;
        self.serve_one(listener)
    }

    fn serve_one(&self, listener: &TcpListener) -> Result<Taken> {
        let clock = Arc::clone(self.connections.clock());
        server::serve_taken_from(listener, self.timeout, clock, |request, peer| {
            let answered =
                self.take(request, peer)
                    .and_then(|(origin, body, receipt, sender, _)| {
                        let answer = receipt.answer(Verdict::Accepted, &*self.signer)?;
                        Ok((sender.taken(Taken::new(origin, body)), answer))
                    });
            match answered {
                Ok((taken, answer)) => (Ok(taken), answer),
                Err(error) => {
                    let refusal = refusal(&error);
                    (Err(error), refusal)
                }
            }
        })?
    }

    /// What one POST from `peer` is heard as: a message that waits for its
    /// receipt, or a refusal answered at once with the status that says
    /// why, its Party turned away while the receive goes on for the others.
    fn hear(&self, request: Request, peer: SocketAddr) -> Heard<Held> {
        match self.take(request, peer) {
            Ok(heard) => Heard::Waiting(heard),
            Err(error) => {
                let refusal = refusal(&error);
                Heard::Refused(error, refusal)
            }
        }
    }

    /// The message a request from `peer` carries, taken: its origin, its
    /// entity unwrapped, and the receipt it earns once accepted.
    fn take(&self, request: Request, peer: SocketAddr) -> Result<Held> {
        let sender = server::Sender::of(&request, peer);
        let mut origin = format!("as2://{peer}{}", request.path);
        let mut message = Message::from_request(request)?;
        if message.to != self.me {
            return Err(protocol_error(format!(
                "a message for {}, and this Party is {}",
                message.to, self.me
            )));
        }
        message.entity = self.signer.unwrap(message.entity)?;
        let receipt = Receipt::for_message(&message, &message.entity, &self.me)?;
        origin.extend([
            "?from=",
            message.from.as_str(),
            "&message-id=",
            message.id.trim_matches(['<', '>']),
        ]);
        Ok((
            origin,
            message.entity.body,
            receipt,
            sender.payload(message.entity.content_type),
            (message.from, message.id),
        ))
    }

    /// Where a target names the Party's endpoint itself, or is empty and
    /// means the one configured (`transport::destination::named`).
    fn resolve<'a>(&'a self, target: &'a str) -> &'a str {
        transport::destination::named(target).unwrap_or(&self.endpoint)
    }

    /// The receipt the Party answered, taken, checked against the message
    /// sent as `sent`.
    fn verify_receipt(&self, response: Response, sent: &str, mic: &[u8]) -> Result<()> {
        http::status::answered(response.status, || {
            format!("the Party answered {}", response.status)
        })?;
        let content_type = response
            .header_value("Content-Type")
            .unwrap_or_default()
            .to_owned();
        let entity = Entity::new(content_type, response.body);
        let receipt = Mdn::from_entity(&self.signer.unwrap(entity)?)?;
        if receipt.original_message_id != sent {
            return Err(protocol_error(format!(
                "a receipt for {}, not for {sent}",
                receipt.original_message_id
            )));
        }
        if !receipt.is_processed() {
            return Err(protocol_error(format!(
                "the Party did not process the message: {}",
                receipt.disposition
            )));
        }
        match &receipt.mic {
            Some((theirs, _)) if theirs == mic => Ok(()),
            Some(_) => Err(protocol_error(
                "the Party's MIC is not the MIC of what was sent",
            )),
            None => Err(protocol_error("a receipt with no MIC in it")),
        }
    }
}

/// The schemes a Party's endpoint is written in: `as2://` is `http://`
/// on the wire, and `as2s://` is `https://`.
#[cfg(feature = "default")]
const SCHEMES: Schemes = Schemes {
    plain: &["http", "as2"],
    secure: &["https", "as2s"],
};

#[cfg(feature = "default")]
impl Transport for As2Transport {
    fn name(&self) -> &'static str {
        "as2"
    }

    fn directions(&self) -> Directions {
        Directions::BOTH
    }

    fn arrivals(&self) -> transport::Arrivals {
        transport::answer::ONE_AT_A_TIME
    }

    fn waiting(&self) -> transport::Waiting {
        transport::Waiting::Waits("the listener waits for a Party's post")
    }

    /// The next message from whichever Party posts first, on the listener
    /// its open bound and the connections Parties keep.
    ///
    /// The Party waits for its answer until the receive cycle has ended
    /// (`receipt::Receipt::answer`): on [`Verdict::Accepted`] the MDN
    /// (signed where a signer is set); on [`Verdict::Refused`] an error MDN,
    /// `processed/error:` and why, the final answer the Party does not send
    /// again after; on [`Verdict::Failed`] `503`, so the Party keeps the
    /// message and sends it again. A POST that is not this Party's message
    /// is answered at once, its Party turned away
    /// ([`Transport::turned_away`]), and the receive goes on for the others.
    fn receive_up_to(&self, _most: usize) -> Result<Vec<Arrived>> {
        self.require_verifier()?;
        let (heard, reply) = self
            .inbound
            .next(self.timeout, |request, peer| self.hear(request, peer))?;
        let (origin, body, receipt, sender, (from, id)) = heard;
        let reply = reply.ok_or_else(|| protocol_error("a message answered unheard"))?;
        let signer = Arc::clone(&self.signer);
        let acknowledgement = Acknowledgement::deferred(move |verdict| {
            // A receipt that cannot be signed lets the Party go unanswered
            // — the dropped reply shuts its connection — and it resends.
            reply.answer(receipt.answer(verdict, &*signer)?)
        });
        Ok(vec![sender.on(
            Arrived::whole(origin, body, acknowledgement).with_record(&[
                "as2",
                &from,
                &self.me,
                id.trim_matches(['<', '>']),
            ]),
        )])
    }

    fn sending(&self) -> transport::Sending {
        transport::Sending::Gathered(
            "the message is signed and encrypted whole, its MIC taken over all of it",
        )
    }

    /// The key is the message's `Message-ID`, `<key@xmip>`
    /// ([`message::message_id_of`]): what a receiving Party detects a
    /// message sent again by, and what its MDN answers.
    fn send_from(&self, target: &str, outgoing: transport::Outgoing<'_>) -> Result<()> {
        self.post(target, outgoing.gather()?.into_owned(), outgoing.key())
    }

    /// The Parties turned away at their own connection: a POST that is not
    /// this Party's message, a head past its bound, a read past the timeout.
    fn turned_away(&self) -> transport::Turned {
        self.inbound.turned_away()
    }
}

#[cfg(feature = "default")]
impl As2Transport {
    /// The one send: one message, its bytes taken, posted to the Party and
    /// its MDN verified.
    fn post(&self, target: &str, bytes: Vec<u8>, key: Option<&str>) -> Result<()> {
        let endpoint = Endpoint::parse_under(self.resolve(target), &SCHEMES)?;
        let plain = Entity::new("application/octet-stream", bytes);
        let mic = message::mic(self.signer.micalg(), &plain.body)?;
        let wrapped = self.signer.wrap(plain)?;
        let message = Message::new(&self.me, &self.party, self.signer.micalg(), wrapped).keyed(key);
        let sent = message.id.clone();
        let request = message.into_request(&endpoint.authority(), endpoint.path());
        let response =
            self.connections
                .exchange(&endpoint, self.timeout, Offer::Http11, &request)?;
        self.verify_receipt(response, &sent, &mic)
    }
}

#[cfg(feature = "default")]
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

    /// Each caller's turn on a Receive Location, and an HTTP/2 peer's frames
    /// in a span both ways, counted on `clock`.
    fn timed_by(mut self, clock: &Arc<dyn xcore::Clock>) -> Self {
        self.inbound = self.inbound.timed_by(clock);
        self.connections = self.connections.timed_by(clock);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use net::http::{read_request, write_response};
    use std::io::{Read, Write};
    use transport::loopback::Loopback;
    use transport::socket;
    use xcore::settings::{Applies, given};

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn far_end() -> (As2Transport, TcpListener, String) {
        let far_end =
            As2Transport::new("as2://127.0.0.1:0/as2", "Seller", "Buyer").timing_out_after(secs(2));
        let (listener, address) = far_end.bind().expect("binding");
        (far_end, listener, address)
    }

    #[test]
    fn as2_declares_its_settings_and_reads_through_them() {
        use xcore::settings::given;
        As2Transport::SETTINGS.assert_sound();
        let given = [
            given("as2_id", "Buyer"),
            given("to_party_id", "Seller"),
            given("timeout", "30s"),
        ];
        let sent =
            As2Transport::open("as2://party:4080/as2", Applies::Send, &given).expect("built");
        let endpoint = Endpoint::parse_under(&sent.endpoint, &SCHEMES).expect("read");
        assert_eq!(
            (endpoint.secure(), endpoint.address()),
            (false, "party:4080".into())
        );
        assert_eq!((sent.me.as_str(), sent.party.as_str()), ("Buyer", "Seller"));
        assert_eq!(sent.timeout, Some(secs(30)));
        let Err(refused) = As2Transport::open("as2://0.0.0.0:4080/as2", Applies::Receive, &given)
        else {
            panic!("a Receive Location names no Party");
        };
        assert!(refused.message.contains("\"to_party_id\""), "{refused}");
    }

    #[test]
    fn a_message_is_posted_and_its_receipt_carries_the_mic_back() {
        let loopback = As2Transport::loopback();
        let first = loopback.round(b"ISA*00*").expect("first");
        assert_eq!(first.bytes, b"ISA*00*");
        assert!(first.origin_uri.starts_with("as2://127.0.0.1:"));
        assert!(first.origin_uri.contains("/as2?from=Buyer&message-id="));
        let long = vec![0x2a; 200_000];
        assert_eq!(loopback.round(&long).expect("second").bytes, long);
        assert_eq!(loopback.round(b"").expect("third").bytes, [] as [u8; 0]);
        assert_eq!(loopback.name(), "as2");
        assert_eq!(loopback.directions(), Directions::BOTH);
        assert!(loopback.claims().is_none());
        assert!(loopback.ceiling().is_none());
        assert!(loopback.refuses(b"ISA").is_none());
    }

    #[test]
    fn every_receive_takes_from_one_kept_listener_and_one_kept_connection() {
        let (seller, _, _) = far_end();
        let address = seller.inbound.bound(|| seller.bind()).expect("bound");
        let endpoint = format!("as2://{address}/as2");
        let buyer = std::thread::spawn(move || {
            let buyer = As2Transport::new(endpoint, "Buyer", "Seller").timing_out_after(secs(2));
            for round in 0..5u8 {
                buyer.send("", &[round]).expect("sent");
            }
            buyer.connections.opened()
        });
        for round in 0..5u8 {
            assert_eq!(taken(&seller).bytes, [round]);
        }
        assert_eq!(
            buyer.join().expect("buyer"),
            1,
            "one connection for every send"
        );
        assert_eq!(seller.inbound.open(), 1);
    }

    #[test]
    fn a_receive_location_entered_as2s_never_listens_in_the_clear() {
        let given = [given("as2_id", "Seller")];
        let secure =
            As2Transport::open("as2s://127.0.0.1:0/as2", Applies::Receive, &given).expect("built");
        let refused = secure.bind().expect_err("no TLS termination yet");
        assert!(!refused.retryable, "{refused}");
        assert!(
            refused
                .message
                .contains("enter it as as2://127.0.0.1:0/as2"),
            "{refused}"
        );
        // Refused as its transport is opened, so the node's start is.
        let error = secure.listening().expect_err("nothing served in the clear");
        assert!(error.message.contains("asks for TLS"), "{error}");
    }

    #[test]
    fn a_post_that_is_not_this_partys_message_turns_its_caller_away_and_the_next_is_taken() {
        let (seller, _, _) = far_end();
        let address = seller.inbound.bound(|| seller.bind()).expect("bound");
        let at = format!("as2://{address}/as2");
        let parties = std::thread::spawn(move || {
            let stranger = As2Transport::new(&at, "Stranger", "Nobody").timing_out_after(secs(2));
            stranger
                .send("", b"ISA")
                .expect_err("not addressed to the Seller");
            let buyer = As2Transport::new(&at, "Buyer", "Seller").timing_out_after(secs(2));
            buyer.send("", b"ISA").expect("receipted");
        });
        assert_eq!(taken(&seller).bytes, b"ISA", "the Location went on");
        parties.join().expect("parties");
        let turned = seller.turned_away();
        assert_eq!(turned.callers.len(), 1, "{turned:?}");
    }

    /// The one message the next receive takes, accepted.
    fn taken(seller: &As2Transport) -> Taken {
        let mut arrived = seller.receive().expect("received");
        assert_eq!(arrived.len(), 1);
        arrived.remove(0).taken().expect("taken")
    }

    #[test]
    fn the_party_hears_its_mdn_on_acceptance_503_on_failure_and_an_error_mdn_on_refusal() {
        let (seller, _, _) = far_end();
        let address = seller.inbound.bound(|| seller.bind()).expect("bound");
        let endpoint = format!("as2://{address}/as2");
        let buyer = std::thread::spawn(move || {
            let buyer = As2Transport::new(endpoint, "Buyer", "Seller").timing_out_after(secs(2));
            let failed = buyer.send("", b"ISA").expect_err("failed");
            buyer.send("", b"ISA").expect("resent, receipted");
            let refused = buyer.send("", b"IEA").expect_err("refused");
            (failed, refused)
        });
        let mut arrived = seller.receive().expect("received");
        let first = arrived.remove(0);
        assert!(first.defers());
        assert!(!buyer.is_finished(), "no answer before the verdict");
        assert!(first.source_record().is_some());
        first.failed().expect("failed");
        assert_eq!(taken(&seller).bytes, b"ISA", "sent again and taken");
        seller
            .receive()
            .expect("the next message")
            .remove(0)
            .refused(transport::Refusal::Unacceptable)
            .expect("refused");
        let (failed, refused) = buyer.join().expect("buyer");
        assert!(failed.retryable, "{failed}");
        assert!(failed.message.contains("503"), "{failed}");
        assert!(!refused.retryable, "not sent again: {refused}");
        assert!(refused.message.contains("processed/error"), "{refused}");
    }

    #[test]
    fn a_target_may_name_the_party_endpoint_itself() {
        let (far_end, listener, address) = far_end();
        let sender = std::thread::spawn(move || {
            As2Transport::new("as2://127.0.0.1:0/as2", "Buyer", "Seller")
                .timing_out_after(secs(2))
                .send(&format!("http://{address}/as2"), b"ISA")
        });
        assert_eq!(far_end.accept_one(&listener).expect("named").bytes, b"ISA");
        sender.join().expect("thread").expect("sent");
    }

    #[test]
    fn the_loopback_returns_the_edges_whole() {
        let loopback = As2Transport::loopback();
        for (name, payload) in transport::payload::edge_payloads() {
            assert_eq!(
                loopback.round(&payload).expect(name).bytes,
                payload,
                "{name}"
            );
        }
    }

    #[test]
    fn a_post_that_is_not_as2_is_answered_400_and_refused() {
        let (far_end, listener, address) = far_end();
        let poster = std::thread::spawn(move || {
            let mut stream = socket::connect_tcp(&address, Some(secs(2))).expect("connect");
            stream
                .write_all(b"POST /as2 HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nISA")
                .expect("write");
            let mut answer = Vec::new();
            stream.read_to_end(&mut answer).expect("read");
            String::from_utf8_lossy_owned(answer)
        });
        let error = far_end.accept_one(&listener).expect_err("not AS2");
        assert!(!error.retryable, "{error}");
        assert!(poster.join().expect("thread").starts_with("HTTP/1.1 400"));
    }

    #[test]
    fn a_message_for_another_party_is_refused_and_the_sender_hears_it() {
        let (far_end, listener, address) = far_end();
        let sender = std::thread::spawn(move || {
            As2Transport::new(format!("as2://{address}/as2"), "Buyer", "Somebody")
                .timing_out_after(secs(2))
                .send("", b"ISA")
        });
        assert!(far_end.accept_one(&listener).is_err());
        let error = sender.join().expect("thread").expect_err("refused");
        assert!(!error.retryable);
        assert!(error.message.contains("400"), "{error}");
    }

    #[test]
    fn a_receipt_that_does_not_match_is_not_a_delivery() {
        let (_, listener, address) = far_end();
        std::thread::spawn(move || {
            let (stream, _) = socket::accept_tcp(&listener, Some(secs(2))).expect("accept");
            let (mut reader, mut writer) = socket::split(stream).expect("split");
            let request = read_request(&mut reader).expect("read").expect("one");
            let message = Message::from_request(request).expect("as2");
            let wrong = Mdn::processed(&message.id, "Seller", vec![0; 32], "sha-256");
            let entity = wrong.entity();
            let answer = Response::new(200)
                .header("Content-Type", &entity.content_type)
                .body(&entity.body);
            write_response(&mut writer, &answer).expect("answered");
        });
        let error = As2Transport::new(format!("http://{address}/as2"), "Buyer", "Seller")
            .timing_out_after(secs(2))
            .send("", b"ISA")
            .expect_err("wrong MIC");
        assert!(error.message.contains("MIC"), "{error}");
        assert!(!error.retryable);
        let (_, listener, address) = far_end();
        std::thread::spawn(move || {
            let (stream, _) = socket::accept_tcp(&listener, Some(secs(2))).expect("accept");
            let (mut reader, mut writer) = socket::split(stream).expect("split");
            read_request(&mut reader).expect("read");
            write_response(&mut writer, &Response::new(503)).expect("answered");
        });
        let error = As2Transport::new(format!("http://{address}/as2"), "Buyer", "Seller")
            .timing_out_after(secs(2))
            .send("", b"ISA")
            .expect_err("busy");
        assert!(error.retryable, "{error}");
    }
}
