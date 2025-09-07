//! By convention, main.zig is where your main function lives in the case that
//! you are building an executable. If you are making a library, the convention
//! is to delete this file and start with root.zig instead.
const std = @import("std");

const Sha256 = std.crypto.hash.sha2.Sha256;
const stdout = std.io.getStdOut().writer();

const aesgcm = std.crypto.aead.aes_gcm.Aes256Gcm;
const rand = std.crypto.random;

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
    const plaintext = try input_file.readToEndAlloc(allocator, 10 * 1024 * 1024); // Max 10MB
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

pub fn main() !void {
    const args = std.os.argv;
    if (args.len < 5) {
        try stdout.print("Usage: {s} <encrypt|decrypt> <input_file> <output_file> <keyfile>\n", .{args[0]});
        return;
    }

    const command = std.mem.span(args[1]);
    const input_path = std.mem.span(args[2]);
    const output_path = std.mem.span(args[3]);
    const keyfile_path = std.mem.span(args[4]);

    const associated_data = ""; // Optional

    if (std.mem.eql(u8, command, "encrypt")) {
        var key: [32]u8 = undefined;
        rand.bytes(&key);
        var nonce: [12]u8 = undefined;
        rand.bytes(&nonce);

        try encryptFile(key, nonce, input_path, output_path, associated_data);
        try saveKeyAndNonce(key, nonce, keyfile_path);
        try stdout.print("File encrypted and key saved.\n", .{});
    } else if (std.mem.eql(u8, command, "decrypt")) {
        const key_nonce = try loadKeyAndNonce(keyfile_path);
        try decryptFile(key_nonce.key, key_nonce.nonce, input_path, output_path, associated_data);
        try stdout.print("File decrypted successfully.\n", .{});
    } else {
        try stdout.print("Invalid command. Use 'encrypt' or 'decrypt'.\n", .{});
    }
}
