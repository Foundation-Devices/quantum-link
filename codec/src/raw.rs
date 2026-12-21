use crate::{ByteSlice, Decode, DecodeValue, Element, Encode, Error, Output, Reader, Writer};

/// decoded value paired with its exact encoded bytes
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Raw<T> {
    pub value: T,
    pub bytes: Box<[u8]>,
}

impl<T: Encode> Raw<T> {
    pub fn new(value: T) -> Self {
        let bytes = value.encode_vec().into_boxed_slice();
        Self { value, bytes }
    }
}

impl<T: Encode> From<T> for Raw<T> {
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

impl<T> Encode for Raw<T> {
    fn encoded_len(&self) -> usize {
        self.bytes.len()
    }

    fn encode(&self, out: &mut Writer<impl Output>) {
        out.put_slice(&self.bytes);
    }
}

impl<T: for<'a> Decode<&'a [u8]>> DecodeValue for Raw<T> {
    fn decode_value<B: ByteSlice>(reader: &mut Reader<B>) -> Result<Self, Error> {
        let mut inner = Reader::new(reader.peek());
        let value = T::decode(&mut inner)?;
        let bytes = reader.take_n(inner.position())?;
        Ok(Self {
            value,
            bytes: Box::from(&*bytes),
        })
    }
}

impl<T> Element for Raw<T> {}
