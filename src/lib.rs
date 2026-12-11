use pyo3::prelude::*;
use rayon::prelude::*;
use std::collections::HashSet;

const SIGNATURES: &[(&[u8], &str)] = &[
    (&[0x50, 0x4B, 0x03, 0x04], "ZIP"),
    (&[0x89, 0x50, 0x4E, 0x47], "PNG"),
    (&[0x7F, 0x45, 0x4C, 0x46], "ELF"),
    (&[0x25, 0x50, 0x44, 0x46], "PDF"),
    (&[0x1F, 0x8B], "GZIP"),
];

/// Returns true if the byte is printable ASCII or common whitespace.
#[inline]
fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7E).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t'
}

/// English letter frequency weight for scoring candidate plaintexts.
#[inline]
fn char_weight(b: u8) -> f64 {
    match b.to_ascii_lowercase() {
        b' ' => 13.0,
        b'e' => 12.7,
        b't' => 9.1,
        b'a' => 8.2,
        b'o' => 7.5,
        b'i' => 7.0,
        b'n' => 6.7,
        b's' => 6.3,
        b'h' => 6.1,
        b'r' => 6.0,
        b'd' => 4.3,
        b'l' => 4.0,
        b'c' => 2.8,
        b'u' => 2.8,
        b'm' => 2.4,
        b'w' => 2.4,
        b'f' => 2.2,
        b'g' => 2.0,
        b'y' => 2.0,
        b'p' => 1.9,
        b'b' => 1.5,
        b'v' => 1.0,
        b'k' => 0.8,
        b'j' | b'x' | b'q' | b'z' => 0.3,
        b'0'..=b'9' => 1.2,
        b'{' | b'}' | b'_' | b'-' | b'.' | b',' | b':' | b'/' | b'!' | b'?' | b'\'' | b'"' => 0.8,
        b'\n' | b'\r' | b'\t' => 1.0,
        0x20..=0x7E => 0.1,
        _ => -50.0,
    }
}

fn contains_flag_prefix(text: &str, flag_prefix: &str) -> bool {
    if !flag_prefix.is_empty() && text.contains(flag_prefix) {
        return true;
    }
    text.contains("flag{") || text.contains("CTF{") || text.contains("picoCTF{")
}

fn score_bytes(bytes: &[u8], flag_prefix: &str) -> (bool, f64, f64) {
    if bytes.is_empty() {
        return (false, 0.0, f64::NEG_INFINITY);
    }

    let mut printable_count = 0usize;
    let mut total_score = 0.0f64;

    for &b in bytes {
        if is_printable_ascii(b) {
            printable_count += 1;
        }
        total_score += char_weight(b);
    }

    let printable_ratio = printable_count as f64 / bytes.len() as f64;
    let avg_score = total_score / bytes.len() as f64;

    let text = String::from_utf8_lossy(bytes);
    let prefix_hit = contains_flag_prefix(&text, flag_prefix);
    let final_score = if prefix_hit {
        avg_score + 1000.0
    } else {
        avg_score
    };

    (prefix_hit, printable_ratio, final_score)
}

fn crack_single_byte_xor_impl(data: &[u8], flag_prefix: &str) -> Vec<(u8, String)> {
    if data.is_empty() {
        return Vec::new();
    }

    let mut candidates: Vec<(bool, f64, u8, String)> = (1u8..=255u8)
        .into_par_iter()
        .filter_map(|key| {
            if key == 0 {
                return None;
            }
            let decoded: Vec<u8> = data.iter().map(|&b| b ^ key).collect();
            let (prefix_hit, printable_ratio, score) = score_bytes(&decoded, flag_prefix);

            // Keep candidates that match a flag prefix (with mostly printable bytes)
            // or are strictly printable ASCII with a strong English score.
            if (prefix_hit && printable_ratio >= 0.85) || (printable_ratio >= 0.98 && score > 1.8) {
                if let Ok(text) = String::from_utf8(decoded.clone()) {
                    return Some((prefix_hit, score, key, text));
                } else if prefix_hit {
                    return Some((
                        prefix_hit,
                        score,
                        key,
                        String::from_utf8_lossy(&decoded).into_owned(),
                    ));
                }
            }
            None
        })
        .collect();

    candidates.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal))
    });

    let mut results = Vec::new();
    let mut non_prefix_count = 0usize;
    for (prefix_hit, _, key, text) in candidates {
        if prefix_hit {
            results.push((key, text));
        } else if non_prefix_count < 3 {
            results.push((key, text));
            non_prefix_count += 1;
        }
    }

    results
}

fn hamming_distance(a: &[u8], b: &[u8]) -> u32 {
    a.iter()
        .zip(b.iter())
        .map(|(&x, &y)| (x ^ y).count_ones())
        .sum()
}

fn top_repeating_keysizes(data: &[u8], max_keysize: usize, limit: usize) -> Vec<usize> {
    let effective_max = max_keysize.min(data.len() / 2);
    if effective_max < 2 || data.len() < 4 {
        return Vec::new();
    }

    let mut scored: Vec<(f64, usize)> = (2..=effective_max)
        .into_par_iter()
        .filter_map(|keysize| {
            let blocks: Vec<&[u8]> = data.chunks_exact(keysize).take(8).collect();
            if blocks.len() < 2 {
                return None;
            }

            let mut total_dist = 0.0f64;
            let mut pairs = 0usize;
            for pair in blocks.windows(2) {
                let dist = hamming_distance(pair[0], pair[1]) as f64;
                total_dist += dist / (keysize as f64);
                pairs += 1;
            }

            if pairs > 0 {
                Some((total_dist / pairs as f64, keysize))
            } else {
                None
            }
        })
        .collect();

    scored.sort_by(|a, b| {
        a.0.partial_cmp(&b.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.1.cmp(&b.1))
    });
    scored.into_iter().take(limit).map(|(_, ks)| ks).collect()
}

fn crack_repeating_xor_keysize_impl(data: &[u8], max_keysize: usize) -> Vec<usize> {
    top_repeating_keysizes(data, max_keysize, 3)
}

#[inline]
fn column_char_weight(b: u8) -> f64 {
    let base = char_weight(b);
    if b.is_ascii_lowercase() {
        base + 0.15
    } else {
        base
    }
}

fn crack_repeating_xor_impl(
    data: &[u8],
    max_keysize: usize,
    flag_prefix: &str,
) -> Vec<(Vec<u8>, String)> {
    if data.len() < 4 {
        return Vec::new();
    }

    // Fast known-prefix crib dragging for short repeating-key XOR ciphertexts
    let mut prefixes: Vec<&[u8]> = vec![
        b"flag{",
        b"picoCTF{",
        b"CTF{",
        b"FLAG{",
        b"HTB{",
        b"THM{",
        b"DUCTF{",
        b"bi0sCTF{",
        b"inctf{",
        b"CSAW{",
        b"dice{",
        b"lactf{",
    ];
    if !flag_prefix.is_empty() && !prefixes.contains(&flag_prefix.as_bytes()) {
        prefixes.push(flag_prefix.as_bytes());
    }
    let mut scored_cribs: Vec<(bool, bool, f64, Vec<u8>, String)> = Vec::new();
    let max_ks = max_keysize.min(data.len() / 2);
    for pref in prefixes {
        if pref.len() < 3 || data.len() < pref.len() {
            continue;
        }
        for pos in 0..=(data.len() - pref.len()) {
            for ks in 2..=max_ks.min(pref.len()) {
                let mut key = vec![0u8; ks];
                let mut known = vec![false; ks];
                let mut consistent = true;
                for (i, &pb) in pref.iter().enumerate() {
                    let kb = data[pos + i] ^ pb;
                    let slot = (pos + i) % ks;
                    if known[slot] && key[slot] != kb {
                        consistent = false;
                        break;
                    }
                    key[slot] = kb;
                    known[slot] = true;
                }
                if !consistent || !known.iter().all(|&k| k) || key.iter().all(|&b| b == 0) {
                    continue;
                }
                let dec: Vec<u8> = data
                    .iter()
                    .enumerate()
                    .map(|(i, &b)| b ^ key[i % ks])
                    .collect();
                if !dec.iter().all(|&b| is_printable_ascii(b)) {
                    continue;
                }
                if let Ok(s) = String::from_utf8(dec) {
                    let after_open = &s[pos + pref.len()..];
                    if let Some(close_idx) = after_open.find('}') {
                        let inner = &after_open[..close_idx];
                        if inner.len() >= 4
                            && inner.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                        {
                            let key_is_printable = key.iter().all(|&b| (0x20..=0x7e).contains(&b));
                            let score: f64 = s.bytes().map(column_char_weight).sum::<f64>() / (s.len() as f64);
                            if !key_is_printable && score < 2.2 {
                                continue;
                            }
                            let starts_at_zero = pos == 0;
                            let ends_at_end = pos + pref.len() + close_idx + 1 == s.len();
                            let whole_buffer_is_full_flag = starts_at_zero && ends_at_end;
                            let boundary_hit = starts_at_zero || ends_at_end;
                            if let Some(existing) = scored_cribs.iter_mut().find(|(_, _, _, k, _)| k == &key) {
                                if (whole_buffer_is_full_flag, boundary_hit, score) > (existing.0, existing.1, existing.2) {
                                    *existing = (whole_buffer_is_full_flag, boundary_hit, score, key, s);
                                }
                            } else {
                                scored_cribs.push((whole_buffer_is_full_flag, boundary_hit, score, key, s));
                            }
                        }
                    }
                }
            }
        }
    }
    if !scored_cribs.is_empty() {
        scored_cribs.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal))
        });
        return scored_cribs.into_iter().take(2).map(|(_, _, _, k, s)| (k, s)).collect();
    }

    let keysize_limit = if data.len() < 64 { 6 } else { 5 };
    let candidate_sizes = top_repeating_keysizes(data, max_keysize, keysize_limit);
    if candidate_sizes.is_empty() {
        return Vec::new();
    }

    let mut candidates: Vec<(bool, f64, Vec<u8>, String)> = candidate_sizes
        .into_par_iter()
        .filter_map(|keysize| {
            let key: Vec<u8> = (0..keysize)
                .into_par_iter()
                .map(|col_idx| {
                    let mut best_key = 0u8;
                    let mut best_score = f64::NEG_INFINITY;
                    for k in 0u8..=255u8 {
                        let mut score = 0.0f64;
                        let mut idx = col_idx;
                        while idx < data.len() {
                            score += column_char_weight(data[idx] ^ k);
                            idx += keysize;
                        }
                        if score > best_score {
                            best_score = score;
                            best_key = k;
                        }
                    }
                    best_key
                })
                .collect();

            if key.iter().all(|&b| b == 0) {
                return None;
            }
            let decoded: Vec<u8> = data
                .iter()
                .enumerate()
                .map(|(i, &b)| b ^ key[i % keysize])
                .collect();
            let (prefix_hit, printable_ratio, score) = score_bytes(&decoded, flag_prefix);

            if (prefix_hit && printable_ratio >= 0.85) || (printable_ratio >= 0.92 && score > 1.5) {
                if let Ok(text) = String::from_utf8(decoded.clone()) {
                    return Some((prefix_hit, score, key, text));
                } else if prefix_hit {
                    return Some((
                        prefix_hit,
                        score,
                        key,
                        String::from_utf8_lossy(&decoded).into_owned(),
                    ));
                }
            }
            None
        })
        .collect();

    candidates.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal))
    });

    let mut results = Vec::new();
    let mut seen_texts = HashSet::new();
    let mut non_prefix_count = 0usize;
    for (prefix_hit, _, key, text) in candidates {
        if !seen_texts.insert(text.clone()) {
            continue;
        }
        if prefix_hit {
            results.push((key, text));
        } else if non_prefix_count < 3 {
            results.push((key, text));
            non_prefix_count += 1;
        }
    }

    results
}

fn crack_caesar_impl(text: &str, flag_prefix: &str) -> Vec<(u8, String)> {
    if text.is_empty() {
        return Vec::new();
    }

    let mut candidates: Vec<(bool, f64, u8, String)> = Vec::new();

    for shift in 1u8..=25u8 {
        let mut shifted = String::with_capacity(text.len());
        for ch in text.chars() {
            let mapped = if ch.is_ascii_lowercase() {
                (((ch as u8 - b'a' + shift) % 26) + b'a') as char
            } else if ch.is_ascii_uppercase() {
                (((ch as u8 - b'A' + shift) % 26) + b'A') as char
            } else {
                ch
            };
            shifted.push(mapped);
        }

        let (prefix_hit, _, score) = score_bytes(shifted.as_bytes(), flag_prefix);
        if prefix_hit || score > 2.2 {
            candidates.push((prefix_hit, score, shift, shifted));
        }
    }

    candidates.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal))
    });

    let mut results = Vec::new();
    let mut non_prefix_count = 0usize;
    for (prefix_hit, _, shift, shifted) in candidates {
        if prefix_hit {
            results.push((shift, shifted));
        } else if non_prefix_count < 3 {
            results.push((shift, shifted));
            non_prefix_count += 1;
        }
    }

    results
}

fn extract_strings_impl(data: &[u8], min_len: usize) -> Vec<String> {
    let min_len = min_len.max(1);
    let mut results = Vec::new();
    let mut seen = HashSet::new();

    // Pass 1: ASCII printable sequences
    let mut current = Vec::new();
    for &b in data {
        if (0x20..=0x7E).contains(&b) || b == b'\t' {
            current.push(b);
        } else {
            if current.len() >= min_len {
                if let Ok(s) = String::from_utf8(std::mem::take(&mut current)) {
                    if seen.insert(s.clone()) {
                        results.push(s);
                    }
                }
            }
            current.clear();
        }
    }
    if current.len() >= min_len {
        if let Ok(s) = String::from_utf8(current) {
            if seen.insert(s.clone()) {
                results.push(s);
            }
        }
    }

    // Pass 2: UTF-16LE printable sequences (check both byte alignments)
    for alignment in 0..2 {
        let mut utf16_buf = Vec::new();
        let mut idx = alignment;
        while idx + 1 < data.len() {
            let lo = data[idx];
            let hi = data[idx + 1];
            if hi == 0x00 && ((0x20..=0x7E).contains(&lo) || lo == b'\t') {
                utf16_buf.push(lo);
            } else {
                if utf16_buf.len() >= min_len {
                    if let Ok(s) = String::from_utf8(std::mem::take(&mut utf16_buf)) {
                        if seen.insert(s.clone()) {
                            results.push(s);
                        }
                    }
                }
                utf16_buf.clear();
            }
            idx += 2;
        }
        if utf16_buf.len() >= min_len {
            if let Ok(s) = String::from_utf8(utf16_buf) {
                if seen.insert(s.clone()) {
                    results.push(s);
                }
            }
        }
    }

    results
}

fn carve_signatures_impl(data: &[u8]) -> Vec<(usize, String)> {
    const CHUNK_SIZE: usize = 65_536;
    if data.is_empty() {
        return Vec::new();
    }

    let mut hits: Vec<(usize, String)> = data
        .par_chunks(CHUNK_SIZE)
        .enumerate()
        .flat_map_iter(|(chunk_idx, chunk)| {
            let base = chunk_idx * CHUNK_SIZE;
            (0..chunk.len()).filter_map(move |local_idx| {
                let offset = base + local_idx;
                let slice = &data[offset..];
                for &(magic, label) in SIGNATURES {
                    if slice.starts_with(magic) {
                        return Some((offset, label.to_string()));
                    }
                }
                None
            })
        })
        .collect();

    hits.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    hits.dedup();
    hits
}

/// Brute-forces all 255 single-byte XOR keys and returns hits matching `flag_prefix`
/// or scoring high as English printable ASCII.
#[pyfunction]
fn crack_single_byte_xor(
    py: Python<'_>,
    data: &[u8],
    flag_prefix: &str,
) -> Vec<(u8, String)> {
    let owned_data = data.to_vec();
    let owned_prefix = flag_prefix.to_string();
    py.allow_threads(move || crack_single_byte_xor_impl(&owned_data, &owned_prefix))
}

/// Uses normalized Hamming distance to return the top 3 likely repeating-key XOR key sizes.
#[pyfunction]
fn crack_repeating_xor_keysize(
    py: Python<'_>,
    data: &[u8],
    max_keysize: usize,
) -> Vec<usize> {
    let owned_data = data.to_vec();
    py.allow_threads(move || crack_repeating_xor_keysize_impl(&owned_data, max_keysize))
}

/// Recovers candidate repeating-key XOR keys and decrypted plaintexts across CPU cores.
#[pyfunction]
fn crack_repeating_xor(
    py: Python<'_>,
    data: &[u8],
    max_keysize: usize,
    flag_prefix: &str,
) -> Vec<(Vec<u8>, String)> {
    let owned_data = data.to_vec();
    let owned_prefix = flag_prefix.to_string();
    py.allow_threads(move || crack_repeating_xor_impl(&owned_data, max_keysize, &owned_prefix))
}

/// Brute-forces all 25 Caesar/ROT shifts and returns likely English or flag-matching strings.
#[pyfunction]
fn crack_caesar(
    py: Python<'_>,
    text: &str,
    flag_prefix: &str,
) -> Vec<(u8, String)> {
    let owned_text = text.to_string();
    let owned_prefix = flag_prefix.to_string();
    py.allow_threads(move || crack_caesar_impl(&owned_text, &owned_prefix))
}

/// Fast ASCII and UTF-16LE printable string extractor.
#[pyfunction]
fn extract_strings(
    py: Python<'_>,
    data: &[u8],
    min_len: usize,
) -> Vec<String> {
    let owned_data = data.to_vec();
    py.allow_threads(move || extract_strings_impl(&owned_data, min_len))
}

/// Scans raw binary blobs for embedded magic-byte offsets (ZIP, PNG, ELF, PDF, GZIP).
#[pyfunction]
fn carve_signatures(py: Python<'_>, data: &[u8]) -> Vec<(usize, String)> {
    let owned_data = data.to_vec();
    py.allow_threads(move || carve_signatures_impl(&owned_data))
}

#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(crack_single_byte_xor, m)?)?;
    m.add_function(wrap_pyfunction!(crack_repeating_xor_keysize, m)?)?;
    m.add_function(wrap_pyfunction!(crack_repeating_xor, m)?)?;
    m.add_function(wrap_pyfunction!(crack_caesar, m)?)?;
    m.add_function(wrap_pyfunction!(extract_strings, m)?)?;
    m.add_function(wrap_pyfunction!(carve_signatures, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_single_byte_xor() {
        let plain = b"flag{rust_xor_works}";
        let cipher: Vec<u8> = plain.iter().map(|b| b ^ 0x42).collect();
        let hits = crack_single_byte_xor_impl(&cipher, "flag{");
        assert!(hits.iter().any(|(k, s)| *k == 0x42 && s == "flag{rust_xor_works}"));
    }

    #[test]
    fn test_repeating_xor_keysize() {
        let plain = b"This is a longer sample English text used to verify repeating key XOR keysize estimation!";
        let key = b"ICE";
        let cipher: Vec<u8> = plain
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ key[i % key.len()])
            .collect();
        let sizes = crack_repeating_xor_keysize_impl(&cipher, 16);
        assert!(sizes.contains(&3));
    }

    #[test]
    fn test_repeating_xor_rayon_crack() {
        let plain = b"flag{rayon_multicore_xor}";
        let key = b"KEY";
        let cipher: Vec<u8> = plain
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ key[i % key.len()])
            .collect();
        let hits = crack_repeating_xor_impl(&cipher, 12, "flag{");
        assert!(
            hits.iter()
                .any(|(k, s)| k == key && s == "flag{rayon_multicore_xor}")
        );
    }

    #[test]
    fn test_caesar() {
        let hits = crack_caesar_impl("synt{pnrfne_pvcure}", "flag{");
        assert!(hits.iter().any(|(s, out)| *s == 13 && out == "flag{caesar_cipher}"));
    }

    #[test]
    fn test_extract_strings_ascii_and_utf16le() {
        let mut blob = vec![0x00, 0x01];
        blob.extend_from_slice(b"hello_ascii");
        blob.extend_from_slice(&[0x00, 0x00]);
        for ch in b"utf16_flag" {
            blob.push(*ch);
            blob.push(0x00);
        }
        let strings = extract_strings_impl(&blob, 5);
        assert!(strings.contains(&"hello_ascii".to_string()));
        assert!(strings.contains(&"utf16_flag".to_string()));
    }

    #[test]
    fn test_carve_signatures() {
        let mut blob = vec![0xAA; 10];
        blob.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        blob.extend_from_slice(&[0x00; 4]);
        blob.extend_from_slice(&[0x89, 0x50, 0x4E, 0x47]);
        blob.extend_from_slice(&[0x1F, 0x8B]);
        let hits = carve_signatures_impl(&blob);
        assert_eq!(
            hits,
            vec![
                (10, "ZIP".to_string()),
                (18, "PNG".to_string()),
                (22, "GZIP".to_string()),
            ]
        );
    }
}
