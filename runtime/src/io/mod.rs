mod reader;
mod writer;

use std::sync::{Arc, Mutex};

use ql_common::StreamId;

pub use self::{
    reader::StreamReader,
    writer::{StreamWriter, StreamWriterFinish},
};
use crate::driver::{DriverCore, StreamTerminal};

pub fn new_stream(
    stream_id: StreamId,
    shared: Arc<Mutex<DriverCore>>,
) -> (StreamReader, StreamWriter, Arc<StreamTerminal>) {
    let terminal = Arc::new(StreamTerminal::default());
    (
        StreamReader::new(stream_id, shared.clone(), terminal.clone()),
        StreamWriter::new(stream_id, shared, terminal.clone()),
        terminal,
    )
}
