//! XMSS signing on this machine. The key file records which leaves are spent:
//! never copy it, restore an old version of it, or delete its lock file.
//!
//! signer keygen <file> | pubkey <file> | sign <file> <32-byte digest, hex>

use solana_xmss::SigningKey;
use std::process::ExitCode;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn run(args: &[String]) -> Result<String, String> {
    let fail = |e: &dyn std::fmt::Debug| format!("{e:?}");
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["keygen", file] => {
            let key = SigningKey::create(file).map_err(|e| fail(&e))?;
            Ok(hex(key.verifying_key().as_bytes()))
        }
        ["pubkey", file] => {
            let key = SigningKey::open(file).map_err(|e| fail(&e))?;
            Ok(hex(key.verifying_key().as_bytes()))
        }
        ["sign", file, digest] => {
            if digest.len() != 64 || !digest.is_ascii() {
                return Err("digest must be 64 hex characters".into());
            }
            let mut bytes = [0u8; 32];
            for (i, b) in bytes.iter_mut().enumerate() {
                *b = u8::from_str_radix(&digest[2 * i..2 * i + 2], 16).map_err(|e| fail(&e))?;
            }
            let mut key = SigningKey::open(file).map_err(|e| fail(&e))?;
            let signature = key.sign(&bytes).map_err(|e| fail(&e))?;
            Ok(hex(signature.as_bytes()))
        }
        _ => Err("usage: signer keygen <file> | pubkey <file> | sign <file> <digest>".into()),
    }
}

fn main() -> ExitCode {
    match run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
