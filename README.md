# Zig File Encryptor/Decryptor

A simple command-line tool written in Zig for encrypting and decrypting files using AES-256-GCM.

![zigrypt](logo.png)

## Features

- Encrypt files with a randomly generated key and nonce.
- Decrypt files using the saved key and nonce.
- Supports associated data (currently set to empty string).

## Requirements

- Zig (version as specified in `.zigversion`)

## Building

Clone the repository and build the project:

```sh
zig build
```

The executable will be in `zig-out/bin/`.

## Usage

### Encrypt a file:
```sh
./zig-out/bin/main encrypt <input_file> <output_file> <keyfile>
```

This generates a random key and nonce, encrypts the input file, saves the encrypted data to the output file, and stores the key and nonce in the keyfile.

### Decrypt a file:
```sh
./zig-out/bin/main decrypt <input_file> <output_file> <keyfile>
```

This loads the key and nonce from the keyfile, decrypts the input file, and saves the decrypted data to the output file.

## Example

Encrypt `example.txt`:
```sh
./zig-out/bin/main encrypt example.txt example.enc example.key
```

Decrypt `example.enc`:
```sh
./zig-out/bin/main decrypt example.enc example_decrypted.txt example.key
```

## Notes

- Maximum file size: 10MB.
- The keyfile contains the 32-byte key followed by the 12-byte nonce.
- Ensure the keyfile is kept secure.