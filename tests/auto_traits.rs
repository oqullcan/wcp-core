use wcp_core::{Envelope, Error, KeyPair, PrivateKey, PublicKey};

fn assert_send_sync<T: Send + Sync>() {}
fn assert_send_sync_static<T: Send + Sync + 'static>() {}

#[test]
fn auto_traits() {
    assert_send_sync::<KeyPair>();
    assert_send_sync::<PublicKey>();
    assert_send_sync::<PrivateKey>();
    assert_send_sync::<Error>();
    assert_send_sync_static::<Envelope<'static>>();

    #[cfg(feature = "alloc")]
    assert_send_sync_static::<wcp_core::Psk<'static>>();

    #[cfg(feature = "hybrid")]
    {
        assert_send_sync::<wcp_core::hybrid::KeyPair>();
        assert_send_sync::<wcp_core::hybrid::PublicKey>();
        assert_send_sync::<wcp_core::hybrid::PrivateKey>();
    }

    #[cfg(feature = "sig")]
    assert_send_sync::<wcp_core::sig::KeyPair>();
}

#[test]
fn error_is_copy_and_eq() {
    fn assert_copy_eq<T: Copy + Eq>() {}
    assert_copy_eq::<Error>();
}
