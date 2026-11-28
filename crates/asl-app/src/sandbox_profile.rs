use std::path::Path;

const DOMAIN: &[u8] = b"ASL-APPCONTAINER-PROFILE-v1\0";
pub const DIRECT_TCP_PORT: u16 = 4001;
pub const DIRECT_QUIC_PORT: u16 = 4002;

pub fn net_profile_name(home: &Path) -> String {
    let canonical = std::fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let normalized = canonical.to_string_lossy();
    let normalized = normalized
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase();
    let mut input = Vec::with_capacity(DOMAIN.len() + home.as_os_str().len());
    input.extend_from_slice(DOMAIN);
    input.extend_from_slice(normalized.as_bytes());
    let digest = blake3::hash(&input);
    format!("asl.net.{}", &digest.to_hex()[..32])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_name_is_stable_and_case_insensitive_for_the_same_home() {
        assert_eq!(
            net_profile_name(Path::new(r"E:\ASL\Profile")),
            net_profile_name(Path::new(r"e:\asl\profile"))
        );
        assert_eq!(
            net_profile_name(Path::new(r"E:\ASL\Profile")),
            net_profile_name(Path::new(r"E:\ASL\Profile\"))
        );
        assert_ne!(
            net_profile_name(Path::new(r"E:\ASL\Profile")),
            net_profile_name(Path::new(r"E:\ASL\Other"))
        );
        let name = net_profile_name(Path::new(r"E:\ASL\Profile"));
        assert_eq!(name.len(), 40);
        assert!(name.starts_with("asl.net."));
    }
}
