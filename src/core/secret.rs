use std::fmt::{Debug, Formatter, Result};

use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct Secret {
    secret: Box<[u8]>,
}

impl Secret {
    pub(crate) fn from_bytes(bytes: impl Into<Box<[u8]>>) -> Self {
        Self { secret: bytes.into() }
    }

    pub(crate) fn expose_secret(&self) -> &[u8] {
        &self.secret
    }
}

impl Debug for Secret {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        write!(f, "Secret([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::KEY_LEN;
    use crate::core::KeyBytes;

    #[test]
    fn secret_exposes_bytes_and_zeroizes_on_request() {
        let mut secret = Secret::from_bytes(vec![1, 2, 3]);

        assert_eq!(secret.expose_secret(), [1, 2, 3]);
        assert_eq!(format!("{secret:?}"), "Secret([REDACTED])");

        secret.zeroize();
        assert_eq!(secret.expose_secret(), [0, 0, 0]);
    }

    #[test]
    fn secret_wraps_box_and_key_bytes() {
        let boxed = Secret::from_bytes(Box::<[u8]>::from([4, 5, 6]));
        assert_eq!(boxed.expose_secret(), [4, 5, 6]);

        let key = KeyBytes::try_new(vec![7; KEY_LEN]).unwrap();
        let from_key = Secret::from_bytes(key.into_inner());
        assert_eq!(from_key.expose_secret(), [7; KEY_LEN]);
    }
}
