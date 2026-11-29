// SPDX-License-Identifier: AGPL-3.0-only
#[derive(Default)]
pub struct ReplayWindow {
    highest: Option<u64>,
    bitmap: u64,
}
impl ReplayWindow {
    pub fn permits(&self, sequence: u64) -> bool {
        match self.highest {
            None => true,
            Some(high) if sequence > high => true,
            Some(high) => high - sequence < 64 && self.bitmap & (1 << (high - sequence)) == 0,
        }
    }
    // 只有认证成功的包才允许更新窗口。
    pub fn commit(&mut self, sequence: u64) {
        match self.highest {
            None => {
                self.highest = Some(sequence);
                self.bitmap = 1;
            }
            Some(high) if sequence > high => {
                let shift = sequence - high;
                self.bitmap = if shift >= 64 {
                    1
                } else {
                    (self.bitmap << shift) | 1
                };
                self.highest = Some(sequence);
            }
            Some(high) if high - sequence < 64 => self.bitmap |= 1 << (high - sequence),
            _ => {}
        }
    }
}
