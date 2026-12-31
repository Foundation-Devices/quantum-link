use core::ops::{Deref, DerefMut};

use bytes::{Buf, Bytes};

use crate::{encode_bytes_raw, BufView, ByteSlice, Decode, Encode, Error, Output, Reader, Writer};

/// raw trailing bytes encoded without a length prefix
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Rest<B>(pub B);

impl<B> Deref for Rest<B> {
    type Target = B;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<B> DerefMut for Rest<B> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<B: AsRef<[u8]>> AsRef<[u8]> for Rest<B> {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<B: AsMut<[u8]>> AsMut<[u8]> for Rest<B> {
    fn as_mut(&mut self) -> &mut [u8] {
        self.0.as_mut()
    }
}

impl<B: BufView> Encode for Rest<B> {
    #[inline]
    fn encoded_len(&self) -> usize {
        self.0.buf().remaining()
    }

    fn encode(&self, out: &mut Writer<impl Output>) {
        encode_bytes_raw(&self.0, out);
    }
}

macro_rules! impl_decode_rest {
    ($($ty:ty => $from_ref:expr),* $(,)?) => {
        $(
            impl<B: ByteSlice> Decode<B> for Rest<$ty> {
                type Ref = Rest<B>;

                #[inline]
                fn decode_ref(reader: &mut Reader<B>) -> Result<Self::Ref, Error> {
                    Ok(Rest(reader.take_all()))
                }

                #[inline]
                fn from_ref(value: Self::Ref) -> Self {
                    Self($from_ref(&*value.0))
                }

                #[inline]
                fn missing_ref() -> Option<Self::Ref> {
                    Some(Rest(B::from_static(&[])?))
                }
            }
        )*
    };
}

impl_decode_rest!(
    Vec<u8> => <[u8]>::to_vec,
    Box<[u8]> => Box::from,
    Bytes => Bytes::copy_from_slice,
);
