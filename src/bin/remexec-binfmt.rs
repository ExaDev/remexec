#![forbid(unsafe_code)]
//! `remexec-binfmt`: register, remove or print the stock `BINFMT_MISC` rule that routes ELF
//! `execve` through `/run/fabric/stub-exec`.
//!
//! `remexec-binfmt line|register|unregister <mount> <name> <interpreter> [<offset> <hex-magic>]`
//! uses the catch-all `\x7fELF` rule unless an offset and hex magic scope it to a marker.

use std::path::Path;
use std::process::ExitCode;

use remexec::{BinfmtMiscRegistration, BinfmtMiscSpec};

fn parse_hex(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("hex magic needs an even number of digits".into());
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn run(args: &[String]) -> Result<(), String> {
    let [action, mount, name, interpreter, scope @ ..] = args else {
        return Err("usage: remexec-binfmt line|register|unregister <mount> <name> <interpreter> [<offset> <hex-magic>]".into());
    };
    let registration = match scope {
        [] => {
            let mut spec = BinfmtMiscSpec::stock_fabric_default();
            spec.name = name.clone();
            spec.interpreter = interpreter.clone();
            BinfmtMiscRegistration::from_spec(&spec)
        }
        [offset, hex] => BinfmtMiscRegistration::scoped(
            name,
            interpreter,
            offset.parse().map_err(|e| format!("offset: {e}"))?,
            &parse_hex(hex)?,
        ),
        _ => return Err("scope takes <offset> <hex-magic>".into()),
    }
    .map_err(|e| e.to_string())?;
    let mount = Path::new(mount);
    match action.as_str() {
        "line" => println!("{}", registration.register_line()),
        "register" => registration.register(mount).map_err(|e| e.to_string())?,
        "unregister" => registration.unregister(mount).map_err(|e| e.to_string())?,
        other => return Err(format!("unknown action {other}")),
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("remexec-binfmt: {e}");
            ExitCode::FAILURE
        }
    }
}
