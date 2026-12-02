/// プロトコル処理で発生するエラー
#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    /// 暗号化に失敗
    #[error("暗号化に失敗しました")]
    Encrypt,

    /// 復号または認証に失敗
    #[error("復号または認証に失敗しました")]
    Decrypt,

    /// 復号または認証に失敗
    #[error("復号または認証に失敗しました")]
    DecryptFailed,

    /// パケットが短すぎる
    #[error("パケットが短すぎます")]
    TooShort,

    /// フレームサイズが上限を超えている
    #[error("フレームサイズが上限を超えています: {size} bytes")]
    FrameTooLarge {
        /// 実際のサイズ
        size: usize,
    },

    /// ペイロード長の上限超過
    #[error("ペイロードが大きすぎます: {size} bytes")]
    PayloadTooLarge {
        /// 実際のサイズ
        size: usize,
    },

    /// フレームの解析に失敗
    #[error("フレームの解析に失敗しました: {0}")]
    FrameParse(&'static str),
}
