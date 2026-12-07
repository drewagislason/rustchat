//! Shared code for rustchat and rustserver. The chat protocol will live here.

/// Version of the workspace, shared by rustchat and rustserver.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_not_empty() {
        assert!(!VERSION.is_empty());
    }
}
