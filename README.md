# ZIGYPT - Secure File Encryption in Zig

A command-line tool written in Zig for encrypting and decrypting files and directories using AES-256-GCM with password-based key derivation.

![zigrypt](logo.png)

## Features

- Encrypt/decrypt individual files or entire directories (including subdirectories)
- Password-based key derivation using Argon2
- AES-256-GCM encryption with authentication
- User consent prompts for directory operations
- Security warnings and forbidden path protection
- Performance timing and file count reporting
- Supports associated data (currently set to empty string)

## Requirements

- Zig (version as specified in `.zigversion`)

## Building

Clone the repository and build the project:

```sh
zig build
```

The executable will be in `zig-out/bin/`.

## Usage

### Encrypt a file or directory:
```sh
./zig-out/bin/zigrypt encrypt <input_path> <output_path> <keyfile>
```

This will prompt for a passphrase, derive a key using Argon2, encrypt the input (file or directory), and save the nonce and salt to the keyfile.

### Decrypt a file or directory:
```sh
./zig-out/bin/zigrypt decrypt <input_path> <output_path> <keyfile>
```

This will prompt for the passphrase, load the nonce and salt from the keyfile, derive the key, and decrypt the input.

## Examples

### Encrypt a single file:
```sh
./zig-out/bin/zigrypt encrypt secret.txt secret.enc secret.key
```

### Encrypt a directory (with user consent):
```sh
./zig-out/bin/zigrypt encrypt myfolder encrypted_folder folder.key
```

### Decrypt a file:
```sh
./zig-out/bin/zigrypt decrypt secret.enc decrypted.txt secret.key
```

### Decrypt a directory:
```sh
./zig-out/bin/zigrypt decrypt encrypted_folder decrypted_folder folder.key
```

## Security Notes
- This is not a production-ready tool; use it at your own risk
- The keyfile contains only the nonce and salt, not the encryption key itself
- The encryption key is derived from your passphrase using Argon2
- Keep your keyfile secure as it contains the parameters needed for decryption
- The tool refuses to operate on system directories for safety
- Maximum file size: 10MB per file (directories can contain multiple files)

## Notes

- Directory operations preserve the folder structure
- Encryption/decryption shows progress with file count and timing
- Wrong passphrase will result in authentication failure during decryption