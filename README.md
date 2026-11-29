# eth-address-miner

finds interesting addresses very quickly

## example output

```
eth-address-miner
> searching for prefix: deadb
> case sensitive: yes
> estimated difficulty: 16^5 (1048576) attempts
> worker threads: 8

[0] iterations / sec = 339643, total iterations = 340127
[1] iterations / sec = 338145, total iterations = 678338
[2] iterations / sec = 347536, total iterations = 1025881
[3] iterations / sec = 338528, total iterations = 1364414

match found!
private key: 0xa6ff9ae4b828679d148caf5985a1240ee09363bd32a921ab8b5f261f29e02907
public key: 0x032a3662a92954fde582f544e9e6281642e406722b6c8626e83edc99ef3b458060
address: 0xdeadbf7074caf261d039580e18bf7dfdddad43d8
```

## instructions

```
cargo build --release
cd target/release
./eth-address-miner deadb
```

Patterns are hex only and may include an optional `0x`. By default, matching is case-sensitive against the EIP-55 checksummed address:

```
./eth-address-miner 0xDeAd
```

Use `--case-insensitive` to ignore checksum casing and match hex only:

```
./eth-address-miner 0xDEAD --case-insensitive
```

Provide a value to `--suffix` to require both a prefix and a suffix.

```
./eth-address-miner B00F --suffix F00B
```

For a suffix-only search, pass `--suffix` without a value.

```
./eth-address-miner BeEf --suffix
```

Use `--threads` to choose the number of worker threads:

```
./eth-address-miner deadb --threads 4
```

Run `./eth-address-miner --help` for all options. Press `Ctrl-C` to stop cleanly.
