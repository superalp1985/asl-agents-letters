use std::io;

use asl_types::ids::Id128;
use libp2p::{
    StreamProtocol,
    futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    request_response::Codec,
};

use super::{check_protocol, require_eof};

pub const BLOB_PROTOCOL: StreamProtocol = StreamProtocol::new("/asl/offline-blob/1.0.0");
pub const MAX_BLOB_CHUNK_BYTES: usize = 1024 * 1024 + 16;
const REQUEST_HEADER_BYTES: usize = 6 + 1 + 16 + 32 + 4 + 8 + 4;
const RESPONSE_HEADER_BYTES: usize = 6 + 16 + 1 + 4;
const REQUEST_MAGIC: &[u8; 6] = b"ASLB01";
const RESPONSE_MAGIC: &[u8; 6] = b"ASLR01";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum BlobOperation {
    Store = 1,
    Fetch = 2,
}

impl BlobOperation {
    fn from_code(value: u8) -> io::Result<Self> {
        match value {
            1 => Ok(Self::Store),
            2 => Ok(Self::Fetch),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobRequest {
    pub operation: BlobOperation,
    pub request_id: Id128,
    pub blob_id: [u8; 32],
    pub chunk_index: u32,
    pub expires_at_ms: u64,
    pub payload: Vec<u8>,
}

impl BlobRequest {
    pub fn validate(&self) -> io::Result<()> {
        if self.blob_id == [0; 32]
            || self.request_id.0 == [0; 16]
            || self.payload.len() > MAX_BLOB_CHUNK_BYTES
            || match self.operation {
                BlobOperation::Store => self.expires_at_ms == 0 || self.payload.is_empty(),
                BlobOperation::Fetch => self.expires_at_ms != 0 || !self.payload.is_empty(),
            }
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(())
    }

    pub fn encode_ipc(&self) -> io::Result<Vec<u8>> {
        self.validate()?;
        let mut bytes = Vec::with_capacity(REQUEST_HEADER_BYTES + self.payload.len());
        bytes.extend_from_slice(REQUEST_MAGIC);
        bytes.push(self.operation as u8);
        bytes.extend_from_slice(&self.request_id.0);
        bytes.extend_from_slice(&self.blob_id);
        bytes.extend_from_slice(&self.chunk_index.to_be_bytes());
        bytes.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        bytes.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&self.payload);
        Ok(bytes)
    }

    pub fn decode_ipc(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < REQUEST_HEADER_BYTES || &bytes[..6] != REQUEST_MAGIC {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let payload_len =
            u32::from_be_bytes(bytes[67..71].try_into().expect("fixed header")) as usize;
        if payload_len > MAX_BLOB_CHUNK_BYTES || bytes.len() != REQUEST_HEADER_BYTES + payload_len {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let request = Self {
            operation: BlobOperation::from_code(bytes[6])?,
            request_id: Id128(bytes[7..23].try_into().expect("fixed header")),
            blob_id: bytes[23..55].try_into().expect("fixed header"),
            chunk_index: u32::from_be_bytes(bytes[55..59].try_into().expect("fixed header")),
            expires_at_ms: u64::from_be_bytes(bytes[59..67].try_into().expect("fixed header")),
            payload: bytes[REQUEST_HEADER_BYTES..].to_vec(),
        };
        request.validate()?;
        Ok(request)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum BlobStatus {
    Stored = 0,
    Data = 1,
    NotFound = 2,
    Rejected = 3,
}

impl BlobStatus {
    fn from_code(value: u8) -> io::Result<Self> {
        match value {
            0 => Ok(Self::Stored),
            1 => Ok(Self::Data),
            2 => Ok(Self::NotFound),
            3 => Ok(Self::Rejected),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }

    fn permits_payload(self, payload: usize) -> bool {
        match self {
            Self::Stored | Self::NotFound | Self::Rejected => payload == 0,
            Self::Data => (1..=MAX_BLOB_CHUNK_BYTES).contains(&payload),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobResponse {
    pub request_id: Id128,
    pub status: BlobStatus,
    pub payload: Vec<u8>,
}

impl BlobResponse {
    pub fn validate(&self) -> io::Result<()> {
        if self.request_id.0 == [0; 16] || !self.status.permits_payload(self.payload.len()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(())
    }

    pub fn encode_ipc(&self) -> io::Result<Vec<u8>> {
        self.validate()?;
        let frame_len = RESPONSE_HEADER_BYTES + self.payload.len();
        let mut bytes = Vec::with_capacity(4 + frame_len);
        bytes.extend_from_slice(&(frame_len as u32).to_be_bytes());
        bytes.extend_from_slice(RESPONSE_MAGIC);
        bytes.extend_from_slice(&self.request_id.0);
        bytes.push(self.status as u8);
        bytes.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&self.payload);
        Ok(bytes)
    }

    pub fn decode_ipc(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < 4 + RESPONSE_HEADER_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let frame_len = u32::from_be_bytes(bytes[..4].try_into().expect("length prefix")) as usize;
        if frame_len != bytes.len() - 4
            || !(RESPONSE_HEADER_BYTES..=RESPONSE_HEADER_BYTES + MAX_BLOB_CHUNK_BYTES)
                .contains(&frame_len)
            || &bytes[4..10] != RESPONSE_MAGIC
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let payload_len =
            u32::from_be_bytes(bytes[27..31].try_into().expect("fixed header")) as usize;
        if payload_len != frame_len - RESPONSE_HEADER_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let response = Self {
            request_id: Id128(bytes[10..26].try_into().expect("fixed header")),
            status: BlobStatus::from_code(bytes[26])?,
            payload: bytes[31..].to_vec(),
        };
        response.validate()?;
        Ok(response)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct BlobCodec;

impl Codec for BlobCodec {
    type Protocol = StreamProtocol;
    type Request = BlobRequest;
    type Response = BlobResponse;

    async fn read_request<T>(
        &mut self,
        protocol: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<BlobRequest>
    where
        T: AsyncRead + Unpin + Send,
    {
        check_protocol(protocol, BLOB_PROTOCOL)?;
        let mut header = [0; REQUEST_HEADER_BYTES];
        io.read_exact(&mut header).await?;
        if &header[..6] != REQUEST_MAGIC {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let payload_len =
            u32::from_be_bytes(header[67..71].try_into().expect("fixed header")) as usize;
        if payload_len > MAX_BLOB_CHUNK_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut payload = vec![0; payload_len];
        io.read_exact(&mut payload).await?;
        require_eof(io).await?;
        let request = BlobRequest {
            operation: BlobOperation::from_code(header[6])?,
            request_id: Id128(header[7..23].try_into().expect("fixed header")),
            blob_id: header[23..55].try_into().expect("fixed header"),
            chunk_index: u32::from_be_bytes(header[55..59].try_into().expect("fixed header")),
            expires_at_ms: u64::from_be_bytes(header[59..67].try_into().expect("fixed header")),
            payload,
        };
        request.validate()?;
        Ok(request)
    }

    async fn read_response<T>(
        &mut self,
        protocol: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<BlobResponse>
    where
        T: AsyncRead + Unpin + Send,
    {
        check_protocol(protocol, BLOB_PROTOCOL)?;
        let mut prefix = [0; 4];
        io.read_exact(&mut prefix).await?;
        let frame_len = u32::from_be_bytes(prefix) as usize;
        if !(RESPONSE_HEADER_BYTES..=RESPONSE_HEADER_BYTES + MAX_BLOB_CHUNK_BYTES)
            .contains(&frame_len)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut header = [0; RESPONSE_HEADER_BYTES];
        io.read_exact(&mut header).await?;
        if &header[..6] != RESPONSE_MAGIC {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let status = BlobStatus::from_code(header[22])?;
        let payload_len =
            u32::from_be_bytes(header[23..27].try_into().expect("fixed header")) as usize;
        if payload_len != frame_len - RESPONSE_HEADER_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut payload = vec![0; payload_len];
        io.read_exact(&mut payload).await?;
        require_eof(io).await?;
        let response = BlobResponse {
            request_id: Id128(header[6..22].try_into().expect("fixed header")),
            status,
            payload,
        };
        response.validate()?;
        Ok(response)
    }

    async fn write_request<T>(
        &mut self,
        protocol: &StreamProtocol,
        io: &mut T,
        request: BlobRequest,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        check_protocol(protocol, BLOB_PROTOCOL)?;
        request.validate()?;
        let mut header = [0; REQUEST_HEADER_BYTES];
        header[..6].copy_from_slice(REQUEST_MAGIC);
        header[6] = request.operation as u8;
        header[7..23].copy_from_slice(&request.request_id.0);
        header[23..55].copy_from_slice(&request.blob_id);
        header[55..59].copy_from_slice(&request.chunk_index.to_be_bytes());
        header[59..67].copy_from_slice(&request.expires_at_ms.to_be_bytes());
        header[67..71].copy_from_slice(&(request.payload.len() as u32).to_be_bytes());
        io.write_all(&header).await?;
        io.write_all(&request.payload).await
    }

    async fn write_response<T>(
        &mut self,
        protocol: &StreamProtocol,
        io: &mut T,
        response: BlobResponse,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        check_protocol(protocol, BLOB_PROTOCOL)?;
        response.validate()?;
        let frame_len = RESPONSE_HEADER_BYTES + response.payload.len();
        let mut header = [0; 4 + RESPONSE_HEADER_BYTES];
        header[..4].copy_from_slice(&(frame_len as u32).to_be_bytes());
        header[4..10].copy_from_slice(RESPONSE_MAGIC);
        header[10..26].copy_from_slice(&response.request_id.0);
        header[26] = response.status as u8;
        header[27..31].copy_from_slice(&(response.payload.len() as u32).to_be_bytes());
        io.write_all(&header).await?;
        io.write_all(&response.payload).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::futures::io::Cursor;

    #[tokio::test]
    async fn blob_request_roundtrips_store_and_fetch() {
        for request in [
            BlobRequest {
                operation: BlobOperation::Store,
                request_id: Id128([1; 16]),
                blob_id: [2; 32],
                chunk_index: 3,
                expires_at_ms: 50_000,
                payload: vec![4; 2048],
            },
            BlobRequest {
                operation: BlobOperation::Fetch,
                request_id: Id128([5; 16]),
                blob_id: [6; 32],
                chunk_index: 7,
                expires_at_ms: 0,
                payload: Vec::new(),
            },
        ] {
            let mut codec = BlobCodec;
            let mut encoded = Cursor::new(Vec::new());
            codec
                .write_request(&BLOB_PROTOCOL, &mut encoded, request.clone())
                .await
                .unwrap();
            encoded.set_position(0);
            assert_eq!(
                codec
                    .read_request(&BLOB_PROTOCOL, &mut encoded)
                    .await
                    .unwrap(),
                request
            );
        }
    }

    #[tokio::test]
    async fn blob_response_roundtrips_ciphertext() {
        let response = BlobResponse {
            request_id: Id128([1; 16]),
            status: BlobStatus::Data,
            payload: vec![7; MAX_BLOB_CHUNK_BYTES],
        };
        let mut codec = BlobCodec;
        let mut encoded = Cursor::new(Vec::new());
        codec
            .write_response(&BLOB_PROTOCOL, &mut encoded, response.clone())
            .await
            .unwrap();
        encoded.set_position(0);
        assert_eq!(
            codec
                .read_response(&BLOB_PROTOCOL, &mut encoded)
                .await
                .unwrap(),
            response
        );
    }
}
