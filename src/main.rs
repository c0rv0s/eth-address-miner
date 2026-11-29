use clap::{error::ErrorKind, CommandFactory, Parser};
use rand::rngs::OsRng;
use secp256k1::Secp256k1;
use sha3::{Digest, Keccak256};
use std::fmt::Write as _;
use std::num::NonZeroUsize;
use std::process;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time;
use std::vec::Vec;

const ADDRESS_HEX_LEN: usize = 40;
const ITERATION_FLUSH_INTERVAL: usize = 4096;
const LONG_PATTERN_WARNING_LEN: usize = 10;

#[derive(Clone, Debug, Eq, PartialEq)]
struct SearchPattern {
    text: String,
    normalized_text: String,
    nibbles: Vec<u8>,
}

impl SearchPattern {
    fn display(&self, case_sensitive: bool) -> &str {
        if case_sensitive {
            &self.text
        } else {
            &self.normalized_text
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SearchMode {
    Prefix,
    Suffix,
}

#[derive(Clone, Debug)]
struct Search {
    prefix: Option<SearchPattern>,
    suffix: Option<SearchPattern>,
    case_sensitive: bool,
}

#[derive(Debug, Parser)]
#[command(
    name = "eth-address-miner",
    version,
    about = "Find Ethereum vanity addresses by hex prefix, suffix, or both."
)]
struct Cli {
    #[arg(
        value_name = "PATTERN",
        value_parser = parse_pattern,
        required_unless_present = "suffix",
        help = "Hex prefix to find. Accepts an optional 0x prefix."
    )]
    pattern: Option<SearchPattern>,

    #[arg(
        short = 'j',
        long = "threads",
        value_name = "THREADS",
        help = "Worker threads to run. Defaults to the number of CPUs."
    )]
    threads: Option<NonZeroUsize>,

    #[arg(
        long,
        value_name = "SUFFIX",
        value_parser = parse_pattern,
        help = "Hex suffix to find. With no value, use the positional pattern as the suffix."
    )]
    suffix: Option<Option<SearchPattern>>,

    #[arg(long, help = "Ignore EIP-55 checksum casing and match hex only.")]
    case_insensitive: bool,
}

impl Cli {
    fn into_search(self) -> Result<Search, clap::Error> {
        let (prefix, suffix) = match self.suffix {
            Some(None) => (None, self.pattern),
            suffix => (self.pattern, suffix.flatten()),
        };
        if prefix.is_none() && suffix.is_none() {
            return Err(Self::command().error(
                ErrorKind::MissingRequiredArgument,
                "provide a hex pattern to search for",
            ));
        }

        Ok(Search {
            prefix,
            suffix,
            case_sensitive: !self.case_insensitive,
        })
    }
}

fn is_hex(s: &str) -> bool {
    s.chars().all(|c| c.is_ascii_hexdigit())
}

fn parse_pattern(input: &str) -> Result<SearchPattern, String> {
    let pattern = input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"))
        .unwrap_or(input);

    validate_pattern(&pattern)?;
    let normalized_text = pattern.to_ascii_lowercase();

    Ok(SearchPattern {
        nibbles: normalized_text
            .bytes()
            .map(hex_nibble)
            .collect::<Result<Vec<_>, _>>()?,
        text: pattern.to_string(),
        normalized_text,
    })
}

fn validate_pattern(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() {
        return Err("pattern must be at least 1 character".to_string());
    }

    if pattern.len() > ADDRESS_HEX_LEN {
        return Err(format!(
            "pattern must be at most {} hex characters. got {}",
            ADDRESS_HEX_LEN,
            pattern.len()
        ));
    }

    if !is_hex(pattern) {
        return Err(format!(
            "pattern must be hex characters only (0-9, a-f). got: \"{}\"",
            pattern
        ));
    }

    Ok(())
}

fn hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(format!("invalid hex character: {}", byte as char)),
    }
}

fn byte_nibble(bytes: &[u8], index: usize) -> u8 {
    let byte = bytes[index / 2];
    if index % 2 == 0 {
        byte >> 4
    } else {
        byte & 0x0f
    }
}

fn matches_pattern(address_bytes: &[u8], pattern_nibbles: &[u8], mode: SearchMode) -> bool {
    let start_index = match mode {
        SearchMode::Prefix => 0,
        SearchMode::Suffix => ADDRESS_HEX_LEN - pattern_nibbles.len(),
    };

    pattern_nibbles
        .iter()
        .enumerate()
        .all(|(index, expected)| byte_nibble(address_bytes, start_index + index) == *expected)
}

fn format_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut hex, "{:02x}", byte).expect("writing to String cannot fail");
    }
    hex
}

fn checksum_address(lower_hex_address: &str) -> String {
    let mut hasher = Keccak256::new();
    hasher.update(lower_hex_address.as_bytes());
    let hash = hasher.finalize();

    lower_hex_address
        .bytes()
        .enumerate()
        .map(|(index, byte)| {
            if byte.is_ascii_digit() || byte_nibble(&hash, index) < 8 {
                byte as char
            } else {
                byte.to_ascii_uppercase() as char
            }
        })
        .collect()
}

impl Search {
    fn pattern_text(&self) -> (&str, &str) {
        (
            self.prefix
                .as_ref()
                .map_or("", |pattern| pattern.display(self.case_sensitive)),
            self.suffix
                .as_ref()
                .map_or("", |pattern| pattern.display(self.case_sensitive)),
        )
    }

    fn matches(&self, address_bytes: &[u8]) -> bool {
        if self.prefix.as_ref().is_some_and(|pattern| {
            !matches_pattern(address_bytes, &pattern.nibbles, SearchMode::Prefix)
        }) || self.suffix.as_ref().is_some_and(|pattern| {
            !matches_pattern(address_bytes, &pattern.nibbles, SearchMode::Suffix)
        }) {
            return false;
        }

        if !self.case_sensitive {
            return true;
        }

        let checksummed_address = checksum_address(&format_hex(address_bytes));
        let (prefix, suffix) = self.pattern_text();
        checksummed_address.starts_with(prefix) && checksummed_address.ends_with(suffix)
    }
}

fn estimated_difficulty(prefix: &str, suffix: &str, case_sensitive: bool) -> String {
    let hex_len = prefix.len() + suffix.len();
    let case_sensitive_letters = if case_sensitive {
        prefix
            .bytes()
            .chain(suffix.bytes())
            .filter(|byte| byte.is_ascii_alphabetic())
            .count()
    } else {
        0
    };
    let exponent = (hex_len * 4) + case_sensitive_letters;
    let expression = if case_sensitive_letters > 0 {
        format!("16^{} * 2^{}", hex_len, case_sensitive_letters)
    } else {
        format!("16^{}", hex_len)
    };

    if exponent <= 127 {
        format!("{} ({}) attempts", expression, 1u128 << exponent)
    } else {
        format!(
            "{} (~{:.2e}) attempts",
            expression,
            2f64.powi(exponent as i32)
        )
    }
}

fn install_ctrl_c_handler(stop: Arc<AtomicBool>, interrupted: Arc<AtomicBool>) {
    if let Err(error) = ctrlc::set_handler(move || {
        interrupted.store(true, Ordering::Relaxed);
        stop.store(true, Ordering::Relaxed);
    }) {
        eprintln!("error: failed to install Ctrl-C handler: {}", error);
        process::exit(1);
    }
}

fn manager(iterations: Arc<AtomicUsize>, stop: Arc<AtomicBool>) {
    let mut counter = 0;
    while !stop.load(Ordering::Relaxed) {
        let past_iterations = iterations.load(Ordering::Relaxed);
        thread::sleep(time::Duration::from_secs(1));

        if stop.load(Ordering::Relaxed) {
            break;
        }

        let curr_iterations = iterations.load(Ordering::Relaxed);
        println!(
            "[{}] iterations / sec = {}, total iterations = {}",
            counter,
            curr_iterations - past_iterations,
            curr_iterations
        );
        counter += 1;
    }
}

fn find(search: Search, iterations: Arc<AtomicUsize>, stop: Arc<AtomicBool>) {
    let secp = Secp256k1::new();
    let mut rng = OsRng::new().expect("OsRng");
    let mut local_iterations = 0;

    while !stop.load(Ordering::Relaxed) {
        let (private_key, public_key) = secp.generate_keypair(&mut rng);
        let serialized_public_key = &public_key.serialize_uncompressed()[1..];

        let mut hasher = Keccak256::new();
        hasher.update(serialized_public_key);
        let hash_result = hasher.finalize();
        let address_bytes = &hash_result[12..];

        if search.matches(address_bytes) && !stop.swap(true, Ordering::Relaxed) {
            println!("\n\x1b[32mmatch found!\x1b[0m");
            println!("private key: 0x{}", private_key.display_secret());
            println!("public key: 0x{}", public_key);
            if search.case_sensitive {
                println!(
                    "address: 0x{}",
                    checksum_address(&format_hex(address_bytes))
                );
            } else {
                println!("address: 0x{}", format_hex(address_bytes));
            }
        }

        local_iterations += 1;
        if local_iterations >= ITERATION_FLUSH_INTERVAL {
            iterations.fetch_add(local_iterations, Ordering::Relaxed);
            local_iterations = 0;
        }
    }

    if local_iterations > 0 {
        iterations.fetch_add(local_iterations, Ordering::Relaxed);
    }
}

fn main() {
    let cli = Cli::parse();
    let num_threads = cli
        .threads
        .map(NonZeroUsize::get)
        .unwrap_or_else(num_cpus::get);
    let search = cli.into_search().unwrap_or_else(|error| error.exit());
    let (prefix, suffix) = search.pattern_text();
    let total_len = prefix.len() + suffix.len();
    let overlap = total_len.saturating_sub(ADDRESS_HEX_LEN);
    if !prefix.ends_with(&suffix[..overlap]) {
        Cli::command()
            .error(
                ErrorKind::ValueValidation,
                "prefix and suffix disagree where they overlap",
            )
            .exit();
    }

    let iterations = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let interrupted = Arc::new(AtomicBool::new(false));

    install_ctrl_c_handler(stop.clone(), interrupted.clone());

    println!("eth-address-miner");
    for (label, pattern) in [("prefix", prefix), ("suffix", suffix)] {
        if !pattern.is_empty() {
            println!("> searching for {}: {}", label, pattern);
        }
    }
    println!(
        "> case sensitive: {}",
        if search.case_sensitive { "yes" } else { "no" }
    );
    println!(
        "> estimated difficulty: {}",
        estimated_difficulty(prefix, &suffix[overlap..], search.case_sensitive)
    );
    if total_len - overlap >= LONG_PATTERN_WARNING_LEN {
        println!(
            "> warning: patterns of {}+ hex characters can take a very long time on CPU",
            LONG_PATTERN_WARNING_LEN
        );
    }
    println!("> worker threads: {}\n", num_threads);

    let mut threads: Vec<thread::JoinHandle<()>> = Vec::new();

    for _ in 0..num_threads {
        let my_search = search.clone();
        let my_iterations = iterations.clone();
        let my_stop = stop.clone();
        threads.push(thread::spawn(move || {
            find(my_search, my_iterations, my_stop);
        }));
    }

    {
        let my_iterations = iterations.clone();
        let my_stop = stop.clone();
        threads.push(thread::spawn(move || {
            manager(my_iterations, my_stop);
        }));
    }

    for thread in threads {
        thread.join().unwrap();
    }

    if interrupted.load(Ordering::Relaxed) {
        eprintln!("\ninterrupted; stopped cleanly.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_pattern_lengths() {
        assert!(parse_pattern("a").is_ok());
        assert!(parse_pattern("0123456789abcdef0123456789abcdef01234567").is_ok());
    }

    #[test]
    fn normalizes_uppercase_pattern() {
        let pattern = parse_pattern("DEAD").unwrap();

        assert_eq!(pattern.text, "DEAD");
        assert_eq!(pattern.normalized_text, "dead");
    }

    #[test]
    fn accepts_optional_0x_prefix() {
        assert_eq!(parse_pattern("0xdead").unwrap().normalized_text, "dead");
        assert_eq!(parse_pattern("0XCAFE").unwrap().normalized_text, "cafe");
    }

    #[test]
    fn rejects_empty_pattern() {
        assert_eq!(
            parse_pattern("").unwrap_err(),
            "pattern must be at least 1 character"
        );
        assert_eq!(
            parse_pattern("0x").unwrap_err(),
            "pattern must be at least 1 character"
        );
    }

    #[test]
    fn rejects_pattern_longer_than_address() {
        assert_eq!(
            parse_pattern("0123456789abcdef0123456789abcdef012345678").unwrap_err(),
            "pattern must be at most 40 hex characters. got 41"
        );
    }

    #[test]
    fn rejects_non_hex_pattern() {
        assert_eq!(
            parse_pattern("deadx").unwrap_err(),
            "pattern must be hex characters only (0-9, a-f). got: \"deadx\""
        );
    }

    #[test]
    fn matches_even_length_prefix() {
        let pattern = parse_pattern("dead").unwrap();
        let address = [0xde, 0xad, 0xbe, 0xef];

        assert!(matches_pattern(
            &address,
            &pattern.nibbles,
            SearchMode::Prefix
        ));
    }

    #[test]
    fn matches_odd_length_prefix() {
        let pattern = parse_pattern("dea").unwrap();
        let address = [0xde, 0xad, 0xbe, 0xef];

        assert!(matches_pattern(
            &address,
            &pattern.nibbles,
            SearchMode::Prefix
        ));
    }

    #[test]
    fn matches_even_length_suffix() {
        let pattern = parse_pattern("beef").unwrap();
        let address = [
            0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad,
            0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
        ];

        assert!(matches_pattern(
            &address,
            &pattern.nibbles,
            SearchMode::Suffix
        ));
    }

    #[test]
    fn matches_odd_length_suffix() {
        let pattern = parse_pattern("eef").unwrap();
        let address = [
            0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad,
            0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
        ];

        assert!(matches_pattern(
            &address,
            &pattern.nibbles,
            SearchMode::Suffix
        ));
    }

    #[test]
    fn rejects_non_matching_pattern() {
        let pattern = parse_pattern("deb").unwrap();
        let address = [
            0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad,
            0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
        ];

        assert!(!matches_pattern(
            &address,
            &pattern.nibbles,
            SearchMode::Prefix
        ));
        assert!(!matches_pattern(
            &address,
            &pattern.nibbles,
            SearchMode::Suffix
        ));
    }

    #[test]
    fn formats_address_hex() {
        assert_eq!(format_hex(&[0x00, 0x0f, 0xde, 0xad]), "000fdead");
    }

    fn hex_bytes(input: &str) -> Vec<u8> {
        input
            .as_bytes()
            .chunks(2)
            .map(|chunk| {
                let high = hex_nibble(chunk[0].to_ascii_lowercase()).unwrap();
                let low = hex_nibble(chunk[1].to_ascii_lowercase()).unwrap();
                (high << 4) | low
            })
            .collect()
    }

    fn parse_search(args: &[&str]) -> Search {
        Cli::try_parse_from(std::iter::once("eth-address-miner").chain(args.iter().copied()))
            .unwrap()
            .into_search()
            .unwrap()
    }

    #[test]
    fn formats_eip_55_checksum_address() {
        assert_eq!(
            checksum_address("52908400098527886e0f7030069857d2e4169ee7"),
            "52908400098527886E0F7030069857D2E4169EE7"
        );
    }

    #[test]
    fn case_sensitive_prefix_matches_checksum_case() {
        let search = parse_search(&["52908400098527886E"]);
        let address = hex_bytes("52908400098527886e0f7030069857d2e4169ee7");

        assert!(search.matches(&address));
    }

    #[test]
    fn case_sensitive_prefix_rejects_wrong_checksum_case() {
        let search = parse_search(&["52908400098527886e"]);
        let address = hex_bytes("52908400098527886e0f7030069857d2e4169ee7");

        assert!(!search.matches(&address));
    }

    #[test]
    fn case_sensitive_suffix_matches_checksum_case() {
        let address = hex_bytes("52908400098527886e0f7030069857d2e4169ee7");

        assert!(parse_search(&["4169EE7", "--suffix"]).matches(&address));
        assert!(parse_search(&["--suffix", "4169EE7"]).matches(&address));
    }

    #[test]
    fn combined_search_requires_both_ends() {
        let address = hex_bytes("52908400098527886e0f7030069857d2e4169ee7");

        assert!(parse_search(&["0x52908400098527886E", "--suffix", "0XEE7"]).matches(&address));
        assert!(!parse_search(&["52908400098527886E", "--suffix", "EE8"]).matches(&address));
        assert!(!parse_search(&["528", "--suffix", "EE7"]).matches(&address));
        assert!(!parse_search(&["52908400098527886E", "--suffix", "ee7"]).matches(&address));
        assert!(parse_search(&[
            "52908400098527886e",
            "--suffix",
            "ee7",
            "--case-insensitive"
        ])
        .matches(&address));
    }

    #[test]
    fn case_sensitive_difficulty_includes_letter_case_cost() {
        assert_eq!(
            estimated_difficulty("a", "F9", true),
            "16^3 * 2^2 (16384) attempts"
        );
        assert_eq!(
            estimated_difficulty("a", "F9", false),
            "16^3 (4096) attempts"
        );
    }
}
