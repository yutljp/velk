/// A set of machine registers, one bit for each index below 128.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct Registers(pub u128);

impl Registers {
    pub fn insert(&mut self, index: u16) {
        if index < 128 {
            self.0 |= 1 << index;
        }
    }

    #[must_use]
    pub fn contains(self, index: u16) -> bool {
        index < 128 && self.0 & 1 << index != 0
    }

    pub fn iter(self) -> impl Iterator<Item = u16> {
        let mut bits = self.0;
        std::iter::from_fn(move || {
            if bits == 0 {
                return None;
            }
            let index = bits.trailing_zeros() as u16;
            bits &= bits - 1;
            Some(index)
        })
    }
}

impl FromIterator<u16> for Registers {
    fn from_iter<I: IntoIterator<Item = u16>>(iter: I) -> Self {
        let mut set = Registers::default();
        for index in iter {
            set.insert(index);
        }
        set
    }
}
