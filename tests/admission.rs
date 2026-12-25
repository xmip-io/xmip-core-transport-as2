//! Exercise normal library admission outside the unit-test build.
#![cfg(feature = "default")]

#[test]
fn unsafe_configuration_is_refused_before_network_io() {
    let receiver =
        xmip_core_transport_as2::As2Transport::new("as2://127.0.0.1:0/", "receiver", "sender");
    let refusal = receiver.bind().expect_err("no signature verifier");
    assert!(refusal.message.contains("signature verifier"));
}
