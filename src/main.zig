//! By convention, main.zig is where your main function lives in the case that
//! you are building an executable. If you are making a library, the convention
//! is to delete this file and start with root.zig instead.
const std = @import("std");

const Sha256 = std.crypto.hash.sha2.Sha256;
//const stdout = std.io.getStdOut().writer();

const aesgcm = std.crypto.aead.aes_gcm.Aes256Gcm;
const rand = std.crypto.random;

const pwhash = std.crypto.pwhash.argon2;

pub fn readfolder() !void {
    const fs = std.fs;

    const allocator = std.heap.page_allocator;
    const file = try fs.cwd().openFile("projectbased_zigbook/AGENTS.md", .{});
    defer file.close();

    const content = try file.readToEndAlloc(allocator, 4000);
    defer allocator.free(content);
}

pub fn openfile(file: []const u8, content: []const u8) !void {
    const cwd = std.fs.cwd();
    const f = try cwd.openFile(file, .{ .mode = .write_only });

    defer f.close();

    try f.seekFromEnd(0);
    var fw = f.writer();
    try fw.writeAll(content);
}

pub fn walkdir(dir_path: []const u8, callback: fn ([]const u8, []const u8, anytype) anyerror!void, context: anytype) !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    const allocator = gpa.allocator();
    defer _ = gpa.deinit();

    const cwd = std.fs.cwd();
    var dir = try cwd.openDir(dir_path, .{ .iterate = true });
    defer dir.close();

    var it = dir.iterate();
    while (try it.next()) |entry| {
        if (entry.kind == .directory) {
            // Recurse into subdirectories
            const sub_path = try std.fs.path.join(allocator, &[_][]const u8{ dir_path, entry.name });
            defer allocator.free(sub_path);
            try walkdir(sub_path, callback, context);
        } else if (entry.kind == .file) {
            const file_path = try std.fs.path.join(allocator, &[_][]const u8{ dir_path, entry.name });
            defer allocator.free(file_path);
            try callback(file_path, entry.name, context);
        }
    }
}

pub fn userConsent(prompt: []const u8) !bool {
    const stdin = std.io.getStdIn().reader();
    const stdout = std.io.getStdOut().writer();

    try stdout.print("{s} (y/n): ", .{prompt});
    var buf: [100]u8 = undefined;
    const line = try stdin.readUntilDelimiterOrEof(&buf, '\n');
    if (line) |input| {
        // Trim whitespace
        const trimmed = std.mem.trim(u8, input, &std.ascii.whitespace);
        if (trimmed.len > 0) {
            const first = std.ascii.toLower(trimmed[0]);
            if (first == 'y') return true;
            if (first == 'n') return false;
        }
    }

    return false;
}

fn encryptCallback(file_path: []const u8, file_name: []const u8, context: anytype) !void {
    const nonce = context.nonce;

    const rel_path = std.fs.path.relative(context.winalloc, ".", file_path) catch file_name;
    defer if (rel_path.ptr != file_name.ptr) context.winalloc.free(rel_path);

    const out_path = try std.fs.path.join(context.winalloc, &[_][]const u8{ context.output_dir, rel_path });
    defer context.winalloc.free(out_path);

    // Ensure output subdirs exist
    try std.fs.cwd().makePath(std.fs.path.dirname(out_path) orelse "");

    try encryptFile(context.key, nonce, file_path, out_path, context.associated_data);
    context.file_count.* += 1;
}

fn decryptCallback(file_path: []const u8, file_name: []const u8, context: anytype) !void {
    const rel_path = std.fs.path.relative(context.winalloc, ".", file_path) catch file_name;
    defer if (rel_path.ptr != file_name.ptr) context.winalloc.free(rel_path);

    const out_path = try std.fs.path.join(context.winalloc, &[_][]const u8{ context.output_dir, rel_path });
    defer context.winalloc.free(out_path);

    try std.fs.cwd().makePath(std.fs.path.dirname(out_path) orelse "");

    try decryptFile(context.key, context.nonce, file_path, out_path, context.associated_data);
}

fn encryptGcm(key: [32]u8, nonce: [12]u8, plaintext: []const u8, associated_data: []const u8) ![]u8 {
    const ciphertext_buf = try std.heap.page_allocator.alloc(u8, plaintext.len);
    defer std.heap.page_allocator.free(ciphertext_buf);

    var tag: [aesgcm.tag_length]u8 = undefined;
    aesgcm.encrypt(ciphertext_buf, &tag, plaintext, associated_data, nonce, key);

    var result = try std.ArrayList(u8).initCapacity(std.heap.page_allocator, plaintext.len + aesgcm.tag_length);
    defer result.deinit();
    try result.appendSlice(ciphertext_buf);
    try result.appendSlice(&tag);
    return result.toOwnedSlice();
}

fn decryptGcm(key: [32]u8, nonce: [12]u8, ciphertext_and_tag: []const u8, associated_data: []const u8) ![]u8 {
    if (ciphertext_and_tag.len < aesgcm.tag_length) return error.InvalidInput;

    const ciphertext_len = ciphertext_and_tag.len - aesgcm.tag_length;
    const ciphertext = ciphertext_and_tag[0..ciphertext_len];
    const tag = ciphertext_and_tag[ciphertext_len..][0..aesgcm.tag_length];

    const plaintext_buf = try std.heap.page_allocator.alloc(u8, ciphertext_len);
    defer std.heap.page_allocator.free(plaintext_buf);

    try aesgcm.decrypt(plaintext_buf, ciphertext, tag.*, associated_data, nonce, key);

    var result = try std.ArrayList(u8).initCapacity(std.heap.page_allocator, ciphertext_len);
    defer result.deinit();
    try result.appendSlice(plaintext_buf);
    return result.toOwnedSlice();
}

const KeyNonce = struct {
    key: [32]u8,
    nonce: [12]u8,
};

fn saveKeyAndNonce(key: [32]u8, nonce: [12]u8, keyfile_path: []const u8) !void {
    const file = try std.fs.cwd().createFile(keyfile_path, .{});
    defer file.close();
    try file.writeAll(&key);
    try file.writeAll(&nonce);
}

fn loadKeyAndNonce(keyfile_path: []const u8) !KeyNonce {
    const file = try std.fs.cwd().openFile(keyfile_path, .{});
    defer file.close();

    var key: [32]u8 = undefined;
    var nonce: [12]u8 = undefined;

    _ = try file.read(&key);
    _ = try file.read(&nonce);

    return KeyNonce{ .key = key, .nonce = nonce };
}

fn encryptFile(key: [32]u8, nonce: [12]u8, input_path: []const u8, output_path: []const u8, associated_data: []const u8) !void {
    const allocator = std.heap.page_allocator;

    const input_file = try std.fs.cwd().openFile(input_path, .{});
    defer input_file.close();
    const plaintext = try input_file.readToEndAlloc(allocator, 1000 * 1024 * 1024); // Max 1000MB
    defer allocator.free(plaintext);

    const encrypted = try encryptGcm(key, nonce, plaintext, associated_data);
    defer allocator.free(encrypted);

    const output_file = try std.fs.cwd().createFile(output_path, .{});
    defer output_file.close();
    try output_file.writeAll(encrypted);
}

fn decryptFile(key: [32]u8, nonce: [12]u8, input_path: []const u8, output_path: []const u8, associated_data: []const u8) !void {
    const allocator = std.heap.page_allocator;

    const input_file = try std.fs.cwd().openFile(input_path, .{});
    defer input_file.close();
    const encrypted = try input_file.readToEndAlloc(allocator, 10 * 1024 * 1024);
    defer allocator.free(encrypted);

    const decrypted = try decryptGcm(key, nonce, encrypted, associated_data);
    defer allocator.free(decrypted);

    const output_file = try std.fs.cwd().createFile(output_path, .{});
    defer output_file.close();
    try output_file.writeAll(decrypted);
}

const KeyNonceSalt = struct {
    key: ?[32]u8,
    nonce: [12]u8,
    salt: [32]u8,
};

const EncryptContext = struct {
    key: [32]u8,
    nonce: [12]u8,
    output_dir: []const u8,
    associated_data: []const u8,
    winalloc: std.mem.Allocator,
    file_count: *usize, // Add counter for files
};

fn deriveKeyFromPassphrase(passphrase: []const u8, salt: [32]u8) ![32]u8 {
    var key: [32]u8 = undefined;
    try pwhash.kdf(std.heap.page_allocator, key[0..], passphrase, salt[0..], pwhash.Params.interactive_2id, pwhash.Mode.argon2id);
    return key;
}

fn saveKeyNonceSalt(nonce: [12]u8, salt: [32]u8, keyfile_path: []const u8) !void {
    const file = try std.fs.cwd().createFile(keyfile_path, .{});
    defer file.close();
    try file.writeAll(&nonce);
    try file.writeAll(&salt);
}

fn loadKeyNonceSalt(keyfile_path: []const u8) !KeyNonceSalt {
    const file = try std.fs.cwd().openFile(keyfile_path, .{});
    defer file.close();

    var nonce: [12]u8 = undefined;
    var salt: [32]u8 = undefined;

    _ = try file.read(&nonce);
    _ = try file.read(&salt);

    return KeyNonceSalt{ .key = null, .nonce = nonce, .salt = salt };
}

fn isDirectory(path: []const u8) !bool {
    _ = std.fs.cwd().openDir(path, .{}) catch |err| {
        //if (err == error.IsDir) return false; // It's a file
        if (err == error.NotDir) return false;

        if (err == error.FileNotFound) return false;
        return err;
    };
    return true; // It's a directory
}

pub fn main() !void {
    const stdout = std.io.getStdOut().writer();

    const winalloc = std.heap.page_allocator;
    const args = try std.process.argsAlloc(winalloc);
    defer std.process.argsFree(winalloc, args);
    //const args = std.os.argv;
    if (args.len < 5) {
        try stdout.print(
            \\
            \\   ____  _____ _____ ____  ____  _____ _____
            \\  /_  / / ___// ___// __ \/ __ \/ ___// ___/ 
            \\   / /__\__ \/ /__ / /_/ / / / /\__ \/ /__ 
            \\  /____/____/\___/ \____/_/ /_/____/\___/ 
            \\                                        
            \\  Z I G Y P T - Secure File Encryption in Zig
            \\
            \\Usage: {s} <encrypt|decrypt> <input_file> <output_file> <keyfile>
        , .{args[0]});
        return;
    }

    const command = args[1];
    const input_path = args[2];
    const output_path = args[3];
    const keyfile_path = args[4];

    const forbidden_prefixes = [_][]const u8{ "/", ".", "..", "/home", "/usr", "/etc", "/var", "/sys", "/proc", "/root" };
    for (forbidden_prefixes) |prefix| {
        if (std.mem.startsWith(u8, input_path, prefix)) {
            std.log.err("Refusing to operate on forbidden path: {s}\n", .{input_path});
            return error.InvalidInput;
        }
    }

    // Check if input is a directory
    const is_dir = try isDirectory(input_path);

    const associated_data = ""; // Optional

    const stdin = std.io.getStdIn().reader();
    var buf: [256]u8 = undefined;

    // TODO: Check colors on different platforms
    //const is_tty = std.posix.isatty(std.posix.STDOUT_FILENO);

    if (std.mem.eql(u8, command, "encrypt")) {
        try stdout.print("Enter passphrase: ", .{});

        const passphrase = try stdin.readUntilDelimiter(&buf, '\n');

        var salt: [32]u8 = undefined;
        rand.bytes(&salt);
        var nonce: [12]u8 = undefined;
        rand.bytes(&nonce);

        const key = try deriveKeyFromPassphrase(passphrase, salt);

        // Start timer
        var timer = try std.time.Timer.start();
        var file_count: usize = 0;

        if (is_dir) {
            const prompt = try std.fmt.allocPrint(winalloc, "\x1b[31mWARNING:\x1b[0m Do you really want to encrypt the directory and all corresponding subdirectories?\n '{s}'?", .{input_path});
            defer winalloc.free(prompt);
            const consent = try userConsent(prompt);
            if (!consent) {
                try stdout.print("Encryption cancelled.\n", .{});
                return;
            }

            try std.fs.cwd().makePath(output_path);

            const context = EncryptContext{ .key = key, .nonce = nonce, .output_dir = output_path, .associated_data = associated_data, .winalloc = winalloc, .file_count = &file_count };
            try walkdir(input_path, encryptCallback, context);
            try stdout.print("Directory encrypted.\n", .{});
        } else {
            // Single file: open and encrypt
            const file = try std.fs.cwd().openFile(input_path, .{});
            defer file.close();
            try encryptFile(key, nonce, input_path, output_path, associated_data);
            file_count = 1;
        }

        const elapsed = timer.read();
        const elapsed_ms = elapsed / std.time.ns_per_ms;
        try stdout.print("Encryption complete. Processed {d} files in {d} ms.\n", .{ file_count, elapsed_ms });

        try saveKeyNonceSalt(nonce, salt, keyfile_path);
    } else if (std.mem.eql(u8, command, "decrypt")) {
        const key_nonce_salt = try loadKeyNonceSalt(keyfile_path);
        try stdout.print("Enter passphrase: ", .{});
        const passphrase = try stdin.readUntilDelimiter(&buf, '\n');

        const key = try deriveKeyFromPassphrase(passphrase, key_nonce_salt.salt);

        if (is_dir) {
            // Create output directory if needed
            try std.fs.cwd().makePath(output_path);

            const context = .{ .key = key, .nonce = key_nonce_salt.nonce, .output_dir = output_path, .associated_data = associated_data, .winalloc = winalloc };
            try walkdir(input_path, decryptCallback, context);
            try stdout.print("Directory decrypted.\n", .{});
        } else {
            // Single file: open and decrypt
            const file = try std.fs.cwd().openFile(input_path, .{});
            defer file.close();
            decryptFile(key, key_nonce_salt.nonce, input_path, output_path, associated_data) catch |err| {
                if (err == error.AuthenticationFailed) {
                    std.log.err("Incorrect passphrase or corrupted file.", .{});
                } else {
                    std.log.err("Decryption failed: {}", .{err});
                }
                return err;
            };
            try stdout.print("File decrypted successfully.\n", .{});
        }
    } else {
        std.log.err("Invalid command. Use 'encrypt' or 'decrypt'.\n", .{});
    }
}
