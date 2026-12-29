# xmip-core-transport-as2

**Receive admission.** A configured Receive Location refuses to start without
a signer that verifies inbound signatures. The built-in unsigned implementation
cannot receive production traffic. Only isolated, single-exchange loopback tests
exercise the unsigned receiver. The wire examples below describe that fixture.

AS2 (Applicability Statement 2) transport, RFC 4130: EDI (Electronic Data Interchange) over HTTP, a POST carrying the payload as its body and the Parties in `AS2-From` and `AS2-To`, answered with an MDN (Message Disposition Notification) carrying the MIC (Message Integrity Check) of what arrived, the receipt a Party keeps as proof of delivery. Each message is one Stream, with the Party ids and its message id kept beside it. A Receive Location listens for Parties and answers each message it takes with an MDN; a Send Location posts to a Party, reads the MDN back on that connection, and refuses the send where the receipt is missing, says anything but processed, or names a MIC other than the one computed here. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

## Sending and receiving

The http technology carries the request, the answer and the endpoint. A Party's endpoint is read by `net::Endpoint` under the schemes this technology declares: `as2://` is `http://` on the wire, and `as2s://` is `https://`. Requests go on connections kept between them (`http::endpoint::Connections`, offering HTTP/1.1).

A Receive Location keeps its listener, bound as its transport is opened (`Configured::listening`), and the connections senders keep open on it (`http::inbound::Inbound`): each receive takes the next request from whichever Party sends first. A POST that is not this Party's message is answered at once, its caller turned away, and the receive goes on for the others (ADR-0018, amendment 2026-11-13).

## Acknowledgement

A Party waits on its connection for its MDN until the runtime's whole receive cycle has ended (runtime-model section 5). The cycle ends in one of three verdicts (`receipt::Receipt::answer`):

- **Accepted**: the MDN, carrying the MIC computed as the message was read.
- **Refused**: an error MDN, its disposition `processed/error:` with the RFC 4130 section 7.4.3 modifier that says why: `authentication-failed` for a sender not identified, `unexpected-processing-error` for one not permitted or content refused. It is a final answer the Party files and does not send again. A Party that asked for no MDN hears HTTP's `401`, `403` or `422` (`http::server::refused`).
- **Failed**: `503 Service Unavailable`, never an error MDN: the transient failure AS2 senders retry, so the Party keeps the message and resends it.

A POST that is not this Party's AS2 message is answered `400` (or `503`) at once. No round trip is added: the MDN goes back on the same exchange, only later.

## The deduplication key

A keyed send (`Outgoing::key`) carries the Journey's identifier in the `Message-ID` header, `<key@xmip>` (`message::message_id_of`): RFC 5322's form, the right-hand side every message this crate sends carries, the same on every attempt on one Journey. A receiving Party detects a message sent again by its `Message-ID` (RFC 4130), and the MDN answers it. An unkeyed `send` carries one of its own, 128 random bits.

## Security

- **The wire.** A Receive Location entered `as2://` listens in the clear; one entered `as2s://` terminates TLS (Transport Layer Security) with the node's `[provision.receive]` certificate (`http::inbound::Inbound::guarded_by`), and is refused as it binds on a node that names none. A send to an `as2s://` or `https://` endpoint goes over Xmip's TLS (Transport Layer Security), [xmip-core-library-tls](https://github.com/xmip-io/xmip-core-library-tls), through the http technology's, which the `tls` feature turns on and the service links.
- **What it presents.** Nothing: the crate declares no frame, so a Location naming a secret is refused as the node starts. The message and the MDN go out as they are: the one `Signer` is `signer::Unsigned`, the exchange two Xmip nodes on one wire agree on and a Party's test bench accepts, and nothing hands the crate another.
- **Not spoken yet.** S/MIME signing and encryption of the message and its MDN, which need a CMS (Cryptographic Message Syntax) engine (open problem 52). Open problem 278 holds both.

## The declaration

`src/declaration.rs` declares the settings and the schemes, `as2` and `as2s`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration).

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `as2_id` | both | required | this Party's AS2 name, sent as `AS2-From` and expected as `AS2-To` |
| `to_party_id` | send | required | the AS2 name of the Party posted to |
| `timeout` | both | optional | how long a Party stalled mid-message is waited on |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
