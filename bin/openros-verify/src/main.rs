//! `openros-verify <pubkey-file> <sig-file> <data-file>` — exit 0 only when the raw
//! 64-byte Ed25519 signature verifies over the data bytes. Used by PID 1 (initramfs)
//! to authenticate `.orospkg` packages before applying them.

use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        eprintln!("Usage: openros-verify <pubkey-file> <sig-file> <data-file>");
        return ExitCode::from(2);
    }
    match openros_pkgsig::verify_file(
        Path::new(&args[0]),
        Path::new(&args[1]),
        Path::new(&args[2]),
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("openros-verify: {e}");
            ExitCode::FAILURE
        }
    }
}
