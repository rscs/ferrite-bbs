//! The LZHUF messages saved from the live JNOS link (each a B1 message's
//! data, CRC first, as reassembled from its blocks), checked again: every one
//! passes its CRC and decompresses to its declared length; what ferrite's own
//! encoder makes of the text decodes back to it; and for the smallest, the
//! encoder's bytes are JNOS's own. This keeps the verification in
//! `SOURCES.md` repeatable without the capture it came from.
//!
//! Private: the files are station mail. Set FERRITE_PRIVATE_FBB_BLOCKS to
//! their directory and pass `--ignored`; it fails if there are none.

use ferrite_fwd::{fbb, lzhuf};

#[test]
#[ignore = "needs the saved messages: set FERRITE_PRIVATE_FBB_BLOCKS and pass --ignored"]
fn saved_jnos_messages_decode_and_reencode() {
    let dir = std::env::var("FERRITE_PRIVATE_FBB_BLOCKS").expect(
        "FERRITE_PRIVATE_FBB_BLOCKS: the directory of saved messages (runs only on purpose)",
    );
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "bin"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no .bin files in {dir}");

    let mut smallest: Option<(usize, Vec<u8>, Vec<u8>)> = None;
    for path in &files {
        let data = std::fs::read(path).unwrap();
        // CRC (2), then the stream: its declared length (4, little end first)
        // and the compressed bits.
        let declared = u32::from_le_bytes(data[2..6].try_into().unwrap()) as usize;
        let text = fbb::decode_data(&data).unwrap_or_else(|e| panic!("{}: {e:?}", path.display()));
        assert_eq!(text.len(), declared, "{}: the declared length", path.display());

        let ours = lzhuf::compress(&text);
        let back = lzhuf::decompress(&ours, declared).unwrap();
        assert_eq!(back, text, "{}: ferrite's encoding decodes back", path.display());
        if smallest.as_ref().is_none_or(|(n, _, _)| data.len() < *n) {
            smallest = Some((data.len(), data[2..].to_vec(), ours));
        }
    }
    let (_, theirs, ours) = smallest.unwrap();
    assert_eq!(ours, theirs, "the smallest: ferrite's encoder makes JNOS's bytes");
    println!(
        "{} saved messages: all decode, all round-trip, the smallest byte for byte",
        files.len()
    );
}
