use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};

const NONCE_PREFIX_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const AAD_DOMAIN: &[u8] = b"ASL-OFFLINE-BLOB-V1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum BlobKind {
    Manifest = 1,
    Data = 2,
}

pub fn encrypt_block(
    key: &[u8; 32],
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    blob_id: &[u8; 32],
    chunk_index: u32,
    kind: BlobKind,
    plaintext: &[u8],
) -> Result<Vec<u8>, chacha20poly1305::aead::Error> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let nonce = block_nonce(nonce_prefix, chunk_index, kind);
    let aad = block_aad(blob_id, chunk_index, kind);
    cipher.encrypt(
        XNonce::from_slice(&nonce),
        Payload {
            msg: plaintext,
            aad: &aad,
        },
    )
}

pub fn decrypt_block(
    key: &[u8; 32],
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    blob_id: &[u8; 32],
    chunk_index: u32,
    kind: BlobKind,
    ciphertext: &[u8],
) -> Result<Vec<u8>, chacha20poly1305::aead::Error> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let nonce = block_nonce(nonce_prefix, chunk_index, kind);
    let aad = block_aad(blob_id, chunk_index, kind);
    cipher.decrypt(
        XNonce::from_slice(&nonce),
        Payload {
            msg: ciphertext,
            aad: &aad,
        },
    )
}

fn block_nonce(
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    chunk_index: u32,
    kind: BlobKind,
) -> [u8; NONCE_LEN] {
    let mut nonce = [0; NONCE_LEN];
    nonce[..NONCE_PREFIX_LEN].copy_from_slice(nonce_prefix);
    nonce[16..20].copy_from_slice(&chunk_index.to_le_bytes());
    nonce[20] = kind as u8;
    nonce[21..].copy_from_slice(b"ASL");
    nonce
}

fn block_aad(blob_id: &[u8; 32], chunk_index: u32, kind: BlobKind) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + blob_id.len() + 5);
    aad.extend_from_slice(AAD_DOMAIN);
    aad.extend_from_slice(blob_id);
    aad.extend_from_slice(&chunk_index.to_le_bytes());
    aad.push(kind as u8);
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];
    const NONCE_PREFIX: [u8; 16] = [3; 16];
    const BLOB_ID: [u8; 32] = [9; 32];

    #[test]
    fn encrypted_manifest_and_data_round_trip() {
        for (kind, index, plaintext) in [
            (BlobKind::Manifest, 0, b"manifest bytes".as_slice()),
            (BlobKind::Data, 4, b"chunk bytes".as_slice()),
        ] {
            let ciphertext =
                encrypt_block(&KEY, &NONCE_PREFIX, &BLOB_ID, index, kind, plaintext).unwrap();
            let decrypted =
                decrypt_block(&KEY, &NONCE_PREFIX, &BLOB_ID, index, kind, &ciphertext).unwrap();
            assert_eq!(decrypted, plaintext);
        }
    }

    #[test]
    fn rejects_wrong_key_blob_id_chunk_index_and_kind() {
        let ciphertext = encrypt_block(
            &KEY,
            &NONCE_PREFIX,
            &BLOB_ID,
            4,
            BlobKind::Data,
            b"chunk bytes",
        )
        .unwrap();

        let mut wrong_key = KEY;
        wrong_key[0] ^= 1;
        let mut wrong_blob_id = BLOB_ID;
        wrong_blob_id[0] ^= 1;

        for result in [
            decrypt_block(
                &wrong_key,
                &NONCE_PREFIX,
                &BLOB_ID,
                4,
                BlobKind::Data,
                &ciphertext,
            ),
            decrypt_block(
                &KEY,
                &NONCE_PREFIX,
                &wrong_blob_id,
                4,
                BlobKind::Data,
                &ciphertext,
            ),
            decrypt_block(
                &KEY,
                &NONCE_PREFIX,
                &BLOB_ID,
                5,
                BlobKind::Data,
                &ciphertext,
            ),
            decrypt_block(
                &KEY,
                &NONCE_PREFIX,
                &BLOB_ID,
                4,
                BlobKind::Manifest,
                &ciphertext,
            ),
        ] {
            assert!(result.is_err());
        }
    }

    #[test]
    fn rejects_modified_ciphertext() {
        let mut ciphertext = encrypt_block(
            &KEY,
            &NONCE_PREFIX,
            &BLOB_ID,
            4,
            BlobKind::Data,
            b"chunk bytes",
        )
        .unwrap();
        ciphertext[0] ^= 1;

        assert!(
            decrypt_block(
                &KEY,
                &NONCE_PREFIX,
                &BLOB_ID,
                4,
                BlobKind::Data,
                &ciphertext
            )
            .is_err()
        );
    }
}
