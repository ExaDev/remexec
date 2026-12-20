//! Stock-kernel `BINFMT_MISC` registration: renders the `register` line for a
//! [`BinfmtMiscSpec`] (or a scoped rule) and writes it to a binfmt_misc mount.

use std::io;
use std::path::Path;

use thiserror::Error;

use crate::bprm::BinfmtMiscSpec;

#[derive(Debug, Error)]
pub enum BinfmtError {
    #[error("invalid binfmt_misc spec: {0}")]
    Invalid(&'static str),
    #[error("binfmt_misc I/O: {0}")]
    Io(#[from] io::Error),
}

/// A magic-matching `BINFMT_MISC` rule handing the binary to an interpreter as an open
/// descriptor (`O`), fixed at registration (`F`) with `argv[0]` preserved (`P`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinfmtMiscRegistration {
    name: String,
    interpreter: String,
    offset: usize,
    magic: Vec<u8>,
}

impl BinfmtMiscRegistration {
    /// The catch-all `\x7fELF` rule of a validated [`BinfmtMiscSpec`].
    pub fn from_spec(spec: &BinfmtMiscSpec) -> Result<Self, BinfmtError> {
        spec.validate().map_err(BinfmtError::Invalid)?;
        Self::scoped(&spec.name, &spec.interpreter, 0, &spec.magic)
    }

    /// A rule matching `magic` at `offset` only, for binaries carrying a marker rather than every
    /// ELF.
    pub fn scoped(
        name: &str,
        interpreter: &str,
        offset: usize,
        magic: &[u8],
    ) -> Result<Self, BinfmtError> {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            return Err(BinfmtError::Invalid("name must be [A-Za-z0-9_.-]+"));
        }
        if !interpreter.starts_with('/') || interpreter.contains([':', '\n']) {
            return Err(BinfmtError::Invalid(
                "interpreter must be an absolute path without ':' or newline",
            ));
        }
        if magic.is_empty() {
            return Err(BinfmtError::Invalid("magic must not be empty"));
        }
        Ok(Self {
            name: name.to_string(),
            interpreter: interpreter.to_string(),
            offset,
            magic: magic.to_vec(),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The line written to `<mount>/register`: `:name:M:offset:magic::interpreter:flags`.
    pub fn register_line(&self) -> String {
        let magic: String = self.magic.iter().map(|b| format!("\\x{b:02x}")).collect();
        format!(
            ":{}:M:{}:{}::{}:POF",
            self.name, self.offset, magic, self.interpreter
        )
    }

    pub fn register(&self, mount: &Path) -> Result<(), BinfmtError> {
        std::fs::write(mount.join("register"), self.register_line())?;
        Ok(())
    }

    /// Remove the rule (`-1` to its entry file).
    pub fn unregister(&self, mount: &Path) -> Result<(), BinfmtError> {
        std::fs::write(mount.join(&self.name), "-1")?;
        Ok(())
    }

    /// Whether the kernel lists the rule as `enabled`.
    pub fn is_enabled(&self, mount: &Path) -> Result<bool, BinfmtError> {
        let entry = std::fs::read_to_string(mount.join(&self.name))?;
        Ok(entry.lines().next() == Some("enabled"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stock_default_renders_catch_all_elf_rule() {
        let reg = BinfmtMiscRegistration::from_spec(&BinfmtMiscSpec::stock_fabric_default())
            .expect("valid");
        assert_eq!(
            reg.register_line(),
            ":fabric-remexec:M:0:\\x7f\\x45\\x4c\\x46::/run/fabric/stub-exec:POF"
        );
    }

    #[test]
    fn rejects_fields_that_break_the_register_grammar() {
        for (name, interp) in [
            ("", "/x"),
            ("a/b", "/x"),
            ("a:b", "/x"),
            ("ok", "relative"),
            ("ok", "/x:y"),
            ("ok", "/x\ny"),
        ] {
            assert!(
                BinfmtMiscRegistration::scoped(name, interp, 0, b"m").is_err(),
                "{name:?} {interp:?}"
            );
        }
        assert!(BinfmtMiscRegistration::scoped("ok", "/x", 0, b"").is_err());
    }

    #[test]
    fn rejects_a_spec_that_drops_a_required_flag() {
        let mut spec = BinfmtMiscSpec::stock_fabric_default();
        spec.flag_open_binary_o = false;
        assert!(BinfmtMiscRegistration::from_spec(&spec).is_err());
    }
}
