/// Whether the `verify_retrieval` fuzz target also gives `data` to its
/// `Padded` source, which answers with bodies of megabytes: about half a second
/// under the fuzz build, so about one input in sixteen. It is the sum of all the octets
/// that chooses: every DER SEQUENCE starts with `0x30`, a multiple of sixteen
/// (BUILD-T032).
pub fn gets_padded(data: &[u8]) -> bool {
    !data.is_empty() && data.iter().fold(0u8, |sum, &b| sum.wrapping_add(b)) % 16 == 0
}
