mod reader;
mod writer;

use std::sync::{Arc, Mutex};

use ql_common::StreamId;

pub use self::{
    reader::StreamReader,
    writer::{StreamWriter, StreamWriterFinish},
};
use crate::driver::{DriverCore, HalfTerminal};

pub fn new_stream(
    stream_id: StreamId,
    shared: Arc<Mutex<DriverCore>>,
) -> (
    StreamReader,
    StreamWriter,
    Arc<HalfTerminal>,
    Arc<HalfTerminal>,
) {
    let reader_terminal = Arc::new(HalfTerminal::new());
    let writer_terminal = Arc::new(HalfTerminal::new());
    (
        StreamReader::new(stream_id, shared.clone(), reader_terminal.clone()),
        StreamWriter::new(stream_id, shared, writer_terminal.clone()),
        reader_terminal,
        writer_terminal,
    )
}
