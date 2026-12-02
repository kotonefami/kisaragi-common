/// シーケンス番号の追跡結果
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequenceResult {
    /// 新規の番号として受理した結果
    Accepted {
        /// 直前の最大番号との間で届かなかった番号の数
        missing: u64,
        /// 最大番号より小さい番号が届いたか
        reordered: bool,
    },
    /// 既に受理した番号
    Duplicate,
    /// 追跡窓より古い番号
    OutOfWindow,
}

/// 直近64個のシーケンス番号を追跡する状態
#[derive(Debug, Clone, Default)]
pub struct SequenceTracker {
    /// これまでに受理した最大の番号
    highest: u64,
    /// 受理済みの番号を表すビットマップ
    bitmap: u64,
    /// 初期化済みかどうか
    initialized: bool,
}

impl SequenceTracker {
    /// シーケンス番号を観測し、判定を返します。
    ///
    /// 欠けた数と並び替えの有無は Accepted に含めます。
    pub fn observe(&mut self, seq: u64) -> SequenceResult {
        if !self.initialized {
            self.highest = seq;
            self.bitmap = 1;
            self.initialized = true;
            return SequenceResult::Accepted {
                missing: 0,
                reordered: false,
            };
        }

        if seq > self.highest {
            let shift = seq - self.highest;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest = seq;
            return SequenceResult::Accepted {
                missing: shift - 1,
                reordered: false,
            };
        }

        let offset = self.highest - seq;
        if offset >= 64 {
            return SequenceResult::OutOfWindow;
        }
        if self.bitmap & (1u64 << offset) != 0 {
            return SequenceResult::Duplicate;
        }
        self.bitmap |= 1u64 << offset;
        SequenceResult::Accepted {
            missing: 0,
            reordered: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 重複と窓外が区別されることを確認します。
    #[test]
    fn duplicate_and_out_of_window_are_distinguished() {
        let mut window = SequenceTracker::default();
        assert_eq!(
            window.observe(100),
            SequenceResult::Accepted {
                missing: 0,
                reordered: false
            }
        );
        assert_eq!(window.observe(100), SequenceResult::Duplicate);
        assert_eq!(
            window.observe(99),
            SequenceResult::Accepted {
                missing: 0,
                reordered: true
            }
        );
        assert_eq!(window.observe(99), SequenceResult::Duplicate);
        assert_eq!(window.observe(35), SequenceResult::OutOfWindow);
    }

    /// 番号の飛びから欠けた数が求まることを確認します。
    #[test]
    fn gap_yields_missing_count() {
        let mut window = SequenceTracker::default();
        let first = window.observe(10);
        assert!(matches!(first, SequenceResult::Accepted { .. }));
        assert_eq!(
            window.observe(15),
            SequenceResult::Accepted {
                missing: 4,
                reordered: false
            }
        );
    }
}
