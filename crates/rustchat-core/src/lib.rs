//! Shared code for rustchat and rustserver. The chat protocol will live here.

/// Version of the workspace, shared by rustchat and rustserver.
///
/// # Examples
///
/// ```
/// println!("rustchat {}", rustchat_core::VERSION);
/// assert!(!rustchat_core::VERSION.is_empty());
/// ```
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_not_empty() {
        assert!(!VERSION.is_empty());
    }
}
