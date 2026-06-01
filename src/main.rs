use rand::rngs::OsRng;
use secp256k1::Secp256k1;
use sha3::{Digest, Keccak256};
use std::env;
use std::process;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time;
use std::vec::Vec;

const ADDRESS_HEX_LEN: usize = 40;

fn is_hex(s: &str) -> bool {
    s.chars().all(|c| c.is_ascii_hexdigit())
}

fn validate_prefix(prefix: &str) -> Result<(), String> {
    if prefix.is_empty() {
        return Err("prefix/suffix must be at least 1 character".to_string());
    }

    if prefix.len() > ADDRESS_HEX_LEN {
        return Err(format!(
            "prefix/suffix must be at most {} hex characters. got {}",
            ADDRESS_HEX_LEN,
            prefix.len()
        ));
    }

    if !is_hex(prefix) {
        return Err(format!(
            "prefix/suffix must be hex characters only (0-9, a-f). got: \"{}\"",
            prefix
        ));
    }

    Ok(())
}

fn manager(iterations: Arc<AtomicUsize>, found: Arc<AtomicBool>) {
    let mut counter = 0;
    while !found.load(Ordering::SeqCst) {
        let past_iterations = iterations.load(Ordering::SeqCst);
        thread::sleep(time::Duration::from_secs(1));
        let curr_iterations = iterations.load(Ordering::SeqCst);
        print!(
            "[{}] iterations / sec = {}, total iterations = {}\n",
            counter,
            curr_iterations - past_iterations,
            curr_iterations
        );
        counter += 1;
    }
}

fn find(prefix: String, iterations: Arc<AtomicUsize>, found: Arc<AtomicBool>) {
    let secp = Secp256k1::new();
    let mut rng = OsRng::new().expect("OsRng");

    while !found.load(Ordering::SeqCst) {
        let (private_key, public_key) = secp.generate_keypair(&mut rng);
        let serialized_public_key = &public_key.serialize_uncompressed()[1..];

        // Hash the public key with Keccak-256
        let mut hasher = Keccak256::new();
        hasher.update(&serialized_public_key);
        let hash_result = hasher.finalize();

        // Convert to hex string and take last 20 bytes (40 hex chars) for address
        let address = format!("{:x}", hash_result);
        let address = &address[24..]; // Take last 20 bytes (40 hex chars)

        if prefix.eq(&address[..prefix.chars().count()]) {
            found.store(true, Ordering::SeqCst);
            thread::sleep(time::Duration::from_secs(1));
            println!("\n\x1b[32mmatch found!\x1b[0m");
            print!("private key: 0x{}\n", private_key.display_secret());
            print!("public key: 0x{}\n", public_key.to_string());
            print!("address: 0x{}\n", address);
        }

        iterations.fetch_add(1, Ordering::SeqCst);
    }
}

fn main() {
    print!("eth-address-miner\n");
    let args: Vec<String> = env::args().collect();
    let prefix = args.get(1).unwrap_or_else(|| {
        eprintln!("error: missing prefix/suffix argument");
        process::exit(1);
    });

    if let Err(message) = validate_prefix(prefix) {
        eprintln!("error: {}", message);
        process::exit(1);
    }

    let num_cpus = num_cpus::get();

    print!("> searching for prefix: {}\n", prefix);
    print!("> number of cpus: {}\n\n", num_cpus);

    let mut threads: Vec<thread::JoinHandle<()>> = Vec::new();
    let iterations = Arc::new(AtomicUsize::new(0));
    let found = Arc::new(AtomicBool::new(false));

    for i in 0..(num_cpus + 1) {
        let my_prefix = prefix.clone();
        let my_iterations = iterations.clone();
        let my_found = found.clone();
        if i < num_cpus {
            threads.push(thread::spawn(move || {
                find(my_prefix, my_iterations, my_found);
            }));
        } else {
            threads.push(thread::spawn(move || {
                manager(my_iterations, my_found);
            }))
        }
    }

    for thread in threads {
        thread.join().unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_prefix_lengths() {
        assert!(validate_prefix("a").is_ok());
        assert!(validate_prefix("0123456789abcdef0123456789abcdef01234567").is_ok());
    }

    #[test]
    fn rejects_empty_prefix() {
        assert_eq!(
            validate_prefix("").unwrap_err(),
            "prefix/suffix must be at least 1 character"
        );
    }

    #[test]
    fn rejects_prefix_longer_than_address() {
        assert_eq!(
            validate_prefix("0123456789abcdef0123456789abcdef012345678").unwrap_err(),
            "prefix/suffix must be at most 40 hex characters. got 41"
        );
    }

    #[test]
    fn rejects_non_hex_prefix() {
        assert_eq!(
            validate_prefix("deadx").unwrap_err(),
            "prefix/suffix must be hex characters only (0-9, a-f). got: \"deadx\""
        );
    }
}
