//! Base64 (RFC 4648, standaardalfabet met padding) voor precies twee maten:
//! de sleutel van 16 bytes (24 tekens) en de accept van 20 bytes (28 tekens).
//!
//! Een eigen kopie van dertig regels in plaats van `leanbase64`: de maten
//! staan vast, er is geen heap nodig, en zo hangt deze crate alleen aan
//! `leancrypto` (README: geen afhankelijkheden op elkaar).

/// Het standaardalfabet.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Codeert `src` in `dst`; `dst` is precies `src.len().div_ceil(3) * 4` lang.
fn encode_into(src: &[u8], dst: &mut [u8]) {
    for (chunk, out) in src.chunks(3).zip(dst.chunks_mut(4)) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, o) in out.iter_mut().enumerate() {
            *o = if i <= chunk.len() {
                let six = (n >> (18 - 6 * i)) & 63;
                ALPHABET.get(six as usize).copied().unwrap_or(b'=')
            } else {
                b'='
            };
        }
    }
}

/// 16 bytes als 24 tekens.
pub(crate) fn encode16(src: &[u8; 16]) -> [u8; 24] {
    let mut out = [0; 24];
    encode_into(src, &mut out);
    out
}

/// 20 bytes als 28 tekens.
pub(crate) fn encode20(src: &[u8; 20]) -> [u8; 28] {
    let mut out = [0; 28];
    encode_into(src, &mut out);
    out
}

/// De 16 bytes van een canonieke tekst van 24 tekens, anders `None`.
///
/// Canoniek: alleen het alfabet, precies `==` aan het eind, en de
/// ongebruikte bits nul. De toets is dat opnieuw coderen dezelfde tekst
/// geeft, dus elke sleutel heeft één tekst.
pub(crate) fn decode16(text: &[u8]) -> Option<[u8; 16]> {
    if text.len() != 24 {
        return None;
    }
    let mut out = [0u8; 16];
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut at = 0;
    for &c in text.get(..22)? {
        let v = ALPHABET.iter().position(|&a| a == c)?;
        acc = (acc << 6) | u32::try_from(v).ok()?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if let Some(o) = out.get_mut(at) {
                *o = (acc >> bits) as u8;
            }
            at += 1;
            acc &= (1 << bits) - 1;
        }
    }
    (encode16(&out) == *<&[u8; 24]>::try_from(text).ok()?).then_some(out)
}
