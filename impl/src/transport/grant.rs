// SPDX-License-Identifier: AGPL-3.0-only
use crate::{Error, Result};

/// 每条邀请只授予一种用途；媒体权限必须由业务同意单独授予。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Grant {
    #[default]
    DiagnosticEcho,
    MediaSession,
}
impl Grant {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DiagnosticEcho => "diagnostic_echo",
            Self::MediaSession => "media_session",
        }
    }
    pub(crate) fn features(self) -> Vec<String> {
        vec![self.as_str().into()]
    }
    pub(crate) fn parse(features: &[String]) -> Result<Self> {
        match features {
            [feature] if feature == "diagnostic_echo" => Ok(Self::DiagnosticEcho),
            [feature] if feature == "media_session" => Ok(Self::MediaSession),
            _ => Err(Error::MissingRequiredFeature),
        }
    }
}
pub(super) fn diagnostic_features() -> Vec<String> {
    Grant::DiagnosticEcho.features()
}
pub(super) fn is_diagnostic(features: &[String]) -> bool {
    features == ["diagnostic_echo"]
}
