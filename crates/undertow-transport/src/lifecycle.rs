//! Lifecycle policy knobs carried on `EndpointConfig` (reconnect backoff and listener restore).

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RestoreMode {
    /// Default: do not persist or auto-bind dynamic listeners across restart.
    #[default]
    Off,
    /// Persist listener specs as saved templates, but never auto-bind on restart.
    Saved,
    /// Auto-bind saved listeners on boot ONLY when covered by an unexpired server-signed grant.
    Auto,
}

impl RestoreMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "saved" => Some(Self::Saved),
            "auto" => Some(Self::Auto),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Saved => "saved",
            Self::Auto => "auto",
        }
    }
}
