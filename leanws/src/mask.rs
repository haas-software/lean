//! De maskers van een client: per frame vier verse bytes uit het geheim dat
//! de aanroeper bij [`crate::Conn::client`] gaf.
//!
//! RFC 6455 §5.3 vraagt per frame een nieuw, onvoorspelbaar masker. De
//! aanroeper geeft één keer 16 bytes echte entropie; daaruit komt een
//! stroom als bij Hash_DRBG (NIST SP 800-90A): SHA-256 over geheim en een
//! teller, 32 bytes per blok, acht maskers per blok. Wie het geheim niet
//! kent, voorspelt het volgende masker niet. Zo hoeft een pong of een
//! echo-close die midden in [`crate::Conn::receive`] ontstaat geen entropie
//! op te vragen, en bestaat er geen pad zonder masker.

use leancrypto::sha256::Sha256;

/// Een maskerbron voor één verbinding.
pub(crate) struct Masker {
    seed: [u8; 16],
    counter: u64,
    pool: [u8; 32],
    used: usize,
}

impl Masker {
    /// Een bron uit `seed`, echte entropie van de aanroeper.
    pub(crate) const fn new(seed: [u8; 16]) -> Self {
        Self {
            seed,
            counter: 0,
            pool: [0; 32],
            used: 32,
        }
    }

    /// Het volgende masker.
    pub(crate) fn next(&mut self) -> [u8; 4] {
        if self.used + 4 > self.pool.len() {
            let mut h = Sha256::new();
            h.update(&self.seed);
            h.update(&self.counter.to_le_bytes());
            self.pool = h.finish();
            // Wrap is pas na 2^64 blokken; dan is de verbinding al eeuwen oud.
            self.counter = self.counter.wrapping_add(1);
            self.used = 0;
        }
        let mut m = [0; 4];
        if let Some(src) = self.pool.get(self.used..self.used + 4) {
            m.copy_from_slice(src);
        }
        self.used += 4;
        m
    }
}

impl Drop for Masker {
    fn drop(&mut self) {
        leancrypto::ct::wipe(&mut self.seed);
        leancrypto::ct::wipe(&mut self.pool);
    }
}
