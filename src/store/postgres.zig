const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const gs = @import("graph_store.zig");

const schema_sql =
    \\CREATE TABLE IF NOT EXISTS nodes (
    \\    node_id TEXT PRIMARY KEY,
    \\    account_id TEXT NOT NULL,
    \\    region TEXT NOT NULL,
    \\    provider_key TEXT NOT NULL,
    \\    type_name TEXT NOT NULL,
    \\    schema_version BIGINT NOT NULL DEFAULT 0,
    \\    desired_config_json TEXT,
    \\    live_state_json TEXT,
    \\    private_state_blob TEXT,
    \\    identity_json TEXT,
    \\    status TEXT NOT NULL DEFAULT 'CLEAN',
    \\    fencing_token BIGINT NOT NULL DEFAULT 0,
    \\    last_observed_at BIGINT NOT NULL DEFAULT 0
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_nodes_account ON nodes(account_id);
    \\CREATE INDEX IF NOT EXISTS idx_nodes_acct_status ON nodes(account_id, status);
    \\CREATE INDEX IF NOT EXISTS idx_nodes_status_obs ON nodes(status, last_observed_at);
    \\CREATE TABLE IF NOT EXISTS edges (
    \\    from_node_id TEXT NOT NULL,
    \\    to_node_id TEXT NOT NULL,
    \\    edge_kind TEXT NOT NULL,
    \\    ref_path TEXT NOT NULL DEFAULT '',
    \\    PRIMARY KEY (from_node_id, to_node_id, edge_kind, ref_path)
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_edges_from ON edges(from_node_id);
    \\CREATE INDEX IF NOT EXISTS idx_edges_to ON edges(to_node_id);
    \\CREATE TABLE IF NOT EXISTS wal_intents (
    \\    intent_id TEXT PRIMARY KEY,
    \\    run_id TEXT NOT NULL,
    \\    node_id TEXT NOT NULL,
    \\    operation TEXT NOT NULL,
    \\    planned_state_json TEXT,
    \\    started_at BIGINT NOT NULL,
    \\    completed_at BIGINT
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_wal_node_open ON wal_intents(node_id) WHERE completed_at IS NULL;
    \\CREATE TABLE IF NOT EXISTS leases (
    \\    node_id TEXT PRIMARY KEY,
    \\    run_id TEXT NOT NULL,
    \\    fencing_token BIGINT NOT NULL,
    \\    expires_at BIGINT NOT NULL
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_leases_run ON leases(run_id);
    \\CREATE INDEX IF NOT EXISTS idx_leases_expires ON leases(expires_at);
    \\CREATE SEQUENCE IF NOT EXISTS substate_fencing_seq;
    \\CREATE TABLE IF NOT EXISTS idempotency_keys (
    \\    idempotency_key TEXT PRIMARY KEY,
    \\    request_fingerprint TEXT NOT NULL,
    \\    status TEXT NOT NULL,
    \\    recovery_point TEXT NOT NULL,
    \\    run_id TEXT NOT NULL,
    \\    response_json TEXT,
    \\    created_at BIGINT NOT NULL,
    \\    expires_at BIGINT NOT NULL
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_idem_expires ON idempotency_keys(expires_at);
;

const ConnParams = struct {
    host: []const u8 = "127.0.0.1",
    port: u16 = 5432,
    user: []const u8 = "postgres",
    password: []const u8 = "",
    database: []const u8 = "postgres",
};

fn parsePgUrl(url: []const u8) !ConnParams {
    var rest = url;
    if (std.mem.startsWith(u8, rest, "postgresql://")) {
        rest = rest["postgresql://".len..];
    } else if (std.mem.startsWith(u8, rest, "postgres://")) {
        rest = rest["postgres://".len..];
    } else {
        return error.InvalidPostgresUrl;
    }

    // Parse query string (?sslmode=...) and refuse silent downgrade when TLS is required.
    if (std.mem.indexOfScalar(u8, rest, '?')) |q| {
        const query = rest[q + 1 ..];
        rest = rest[0..q];
        var it = std.mem.splitScalar(u8, query, '&');
        while (it.next()) |kv| {
            if (std.mem.indexOfScalar(u8, kv, '=')) |eq| {
                const k = kv[0..eq];
                const v = kv[eq + 1 ..];
                if (std.mem.eql(u8, k, "sslmode")) {
                    if (std.mem.eql(u8, v, "require") or
                        std.mem.eql(u8, v, "verify-ca") or
                        std.mem.eql(u8, v, "verify-full"))
                    {
                        return error.TlsRequiredButUnsupported;
                    }
                }
            }
        }
    }

    var out = ConnParams{};
    var authority = rest;
    if (std.mem.indexOfScalar(u8, rest, '/')) |slash| {
        authority = rest[0..slash];
        const db = rest[slash + 1 ..];
        if (db.len > 0) out.database = db;
    }

    var hostport = authority;
    if (std.mem.lastIndexOfScalar(u8, authority, '@')) |at| {
        const userinfo = authority[0..at];
        hostport = authority[at + 1 ..];
        if (std.mem.indexOfScalar(u8, userinfo, ':')) |colon| {
            if (colon > 0) out.user = userinfo[0..colon];
            out.password = userinfo[colon + 1 ..];
        } else if (userinfo.len > 0) {
            out.user = userinfo;
        }
    }

    if (std.mem.lastIndexOfScalar(u8, hostport, ':')) |colon| {
        if (colon > 0) out.host = hostport[0..colon];
        out.port = std.fmt.parseInt(u16, hostport[colon + 1 ..], 10) catch 5432;
    } else if (hostport.len > 0) {
        out.host = hostport;
    }
    return out;
}

const PgResult = struct {
    alloc: Allocator,
    rows: [][](?[]u8),
    command_tag: []u8,
    sqlstate: ?[5]u8 = null,
    err_msg: ?[]u8 = null,

    fn deinit(self: *PgResult) void {
        for (self.rows) |row| {
            for (row) |col| {
                if (col) |s| self.alloc.free(s);
            }
            self.alloc.free(row);
        }
        self.alloc.free(self.rows);
        self.alloc.free(self.command_tag);
        if (self.err_msg) |m| self.alloc.free(m);
    }

    fn rowsAffected(self: *const PgResult) i64 {
        // Command tags look like "UPDATE 1", "DELETE 3", "INSERT 0 1"
        const last_sp = std.mem.lastIndexOfScalar(u8, self.command_tag, ' ') orelse return 0;
        return std.fmt.parseInt(i64, self.command_tag[last_sp + 1 ..], 10) catch 0;
    }

    fn isSerializationRetry(self: *const PgResult) bool {
        const st = self.sqlstate orelse return false;
        return std.mem.eql(u8, &st, "40001") or std.mem.eql(u8, &st, "40P01");
    }
};

const PgMsg = struct {
    tag: u8,
    body: []u8,
};

const PgConn = struct {
    alloc: Allocator,
    io: Io,
    stream: Io.net.Stream,
    read_buf: std.ArrayList(u8) = .empty,
    read_pos: usize = 0,

    fn connect(alloc: Allocator, io: Io, url: []const u8) !PgConn {
        const params = try parsePgUrl(url);
        const stream: Io.net.Stream = if (Io.net.IpAddress.parse(params.host, params.port)) |ip|
            try ip.connect(io, .{ .mode = .stream })
        else |_| blk: {
            const hn = try Io.net.HostName.init(params.host);
            break :blk try hn.connect(io, params.port, .{ .mode = .stream });
        };
        errdefer stream.close(io);

        // Enable TCP keepalive and bounded read/write timeouts (35s, above Postgres 30s statement_timeout)
        // so dead networks or half-open sockets fail fast instead of hanging forever.
        const keepalive: i32 = 1;
        std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.KEEPALIVE, std.mem.asBytes(&keepalive)) catch {};
        const sock_tv = std.posix.timeval{ .sec = 35, .usec = 0 };
        std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, std.mem.asBytes(&sock_tv)) catch {};
        std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, std.mem.asBytes(&sock_tv)) catch {};

        var conn = PgConn{
            .alloc = alloc,
            .io = io,
            .stream = stream,
        };
        errdefer conn.read_buf.deinit(alloc);

        try conn.startupHandshake(params);
        return conn;
    }

    fn deinit(self: *PgConn) void {
        // Send graceful Terminate ('X', len=4)
        const term = [_]u8{ 'X', 0, 0, 0, 4 };
        self.writeAll(&term) catch {};
        self.stream.close(self.io);
        self.read_buf.deinit(self.alloc);
    }

    fn writeAll(self: *PgConn, data: []const u8) !void {
        var wbuf: [8192]u8 = undefined;
        var sw = self.stream.writer(self.io, &wbuf);
        try sw.interface.writeAll(data);
        try sw.interface.flush();
    }

    fn readExact(self: *PgConn, out: []u8) !void {
        var filled: usize = 0;
        while (filled < out.len) {
            const avail = self.read_buf.items.len - self.read_pos;
            if (avail > 0) {
                const take = @min(avail, out.len - filled);
                @memcpy(out[filled .. filled + take], self.read_buf.items[self.read_pos .. self.read_pos + take]);
                self.read_pos += take;
                filled += take;
                if (self.read_pos == self.read_buf.items.len) {
                    self.read_buf.clearRetainingCapacity();
                    self.read_pos = 0;
                }
                continue;
            }
            var tmp: [16384]u8 = undefined;
            var slices = [_][]u8{&tmp};
            const n = try self.stream.read(self.io, &slices);
            if (n == 0) return error.EndOfStream;
            try self.read_buf.appendSlice(self.alloc, tmp[0..n]);
        }
    }

    fn readMsg(self: *PgConn) !PgMsg {
        var hdr: [5]u8 = undefined;
        try self.readExact(&hdr);
        const tag = hdr[0];
        const total_len = std.mem.readInt(u32, hdr[1..5], .big);
        if (total_len < 4) return error.InvalidPgMessage;
        const body_len: usize = total_len - 4;
        const body = try self.alloc.alloc(u8, body_len);
        errdefer self.alloc.free(body);
        if (body_len > 0) try self.readExact(body);
        return .{ .tag = tag, .body = body };
    }

    fn startupHandshake(self: *PgConn, params: ConnParams) !void {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(self.alloc);

        // Placeholder length + protocol v3.0 (196608)
        try buf.appendSlice(self.alloc, &[_]u8{ 0, 0, 0, 0, 0, 3, 0, 0 });
        try buf.appendSlice(self.alloc, "user");
        try buf.append(self.alloc, 0);
        try buf.appendSlice(self.alloc, params.user);
        try buf.append(self.alloc, 0);
        try buf.appendSlice(self.alloc, "database");
        try buf.append(self.alloc, 0);
        try buf.appendSlice(self.alloc, params.database);
        try buf.append(self.alloc, 0);
        try buf.appendSlice(self.alloc, "client_encoding");
        try buf.append(self.alloc, 0);
        try buf.appendSlice(self.alloc, "UTF8");
        try buf.append(self.alloc, 0);
        try buf.append(self.alloc, 0);

        std.mem.writeInt(u32, buf.items[0..4], @intCast(buf.items.len), .big);
        try self.writeAll(buf.items);

        // SCRAM-SHA-256 state across auth round-trips
        var scram_nonce: [24]u8 = undefined;
        var scram_client_first_bare: ?[]u8 = null;
        defer if (scram_client_first_bare) |s| self.alloc.free(s);
        var scram_server_sig: [32]u8 = undefined;
        var have_scram_sig = false;

        while (true) {
            const msg = try self.readMsg();
            defer self.alloc.free(msg.body);

            switch (msg.tag) {
                'R' => {
                    if (msg.body.len < 4) return error.InvalidPgMessage;
                    const auth_code = std.mem.readInt(u32, msg.body[0..4], .big);
                    switch (auth_code) {
                        0 => {}, // AuthenticationOk
                        3 => {
                            // Cleartext password
                            try self.sendPasswordMsg(params.password);
                        },
                        5 => {
                            // MD5 password
                            if (msg.body.len < 8) return error.InvalidPgMessage;
                            const salt = msg.body[4..8];
                            var h1: [16]u8 = undefined;
                            var md5_1 = std.crypto.hash.Md5.init(.{});
                            md5_1.update(params.password);
                            md5_1.update(params.user);
                            md5_1.final(&h1);
                            const h1_hex = std.fmt.bytesToHex(h1, .lower);

                            var h2: [16]u8 = undefined;
                            var md5_2 = std.crypto.hash.Md5.init(.{});
                            md5_2.update(&h1_hex);
                            md5_2.update(salt);
                            md5_2.final(&h2);
                            const h2_hex = std.fmt.bytesToHex(h2, .lower);

                            var full: [35]u8 = undefined;
                            @memcpy(full[0..3], "md5");
                            @memcpy(full[3..35], &h2_hex);
                            try self.sendPasswordMsg(&full);
                        },
                        10 => {
                            // AuthenticationSASL (SCRAM-SHA-256)
                            if (std.mem.indexOf(u8, msg.body[4..], "SCRAM-SHA-256") == null) {
                                return error.UnsupportedAuthMethod;
                            }
                            var rand_raw: [18]u8 = undefined;
                            Io.random(self.io, &rand_raw);
                            _ = std.base64.standard.Encoder.encode(&scram_nonce, &rand_raw);

                            const bare = try std.fmt.allocPrint(self.alloc, "n=,r={s}", .{scram_nonce});
                            scram_client_first_bare = bare;
                            const client_first = try std.fmt.allocPrint(self.alloc, "n,,{s}", .{bare});
                            defer self.alloc.free(client_first);

                            const mech = "SCRAM-SHA-256";
                            var pbuf: std.ArrayList(u8) = .empty;
                            defer pbuf.deinit(self.alloc);
                            try pbuf.append(self.alloc, 'p');
                            try pbuf.appendSlice(self.alloc, &[_]u8{ 0, 0, 0, 0 });
                            try pbuf.appendSlice(self.alloc, mech);
                            try pbuf.append(self.alloc, 0);
                            var cflen: [4]u8 = undefined;
                            std.mem.writeInt(u32, &cflen, @intCast(client_first.len), .big);
                            try pbuf.appendSlice(self.alloc, &cflen);
                            try pbuf.appendSlice(self.alloc, client_first);
                            std.mem.writeInt(u32, pbuf.items[1..5], @intCast(pbuf.items.len - 1), .big);
                            try self.writeAll(pbuf.items);
                        },
                        11 => {
                            // AuthenticationSASLContinue
                            const server_first = msg.body[4..];
                            const bare = scram_client_first_bare orelse return error.InvalidPgMessage;
                            var srv_nonce: []const u8 = "";
                            var salt_b64: []const u8 = "";
                            var iter_cnt: u32 = 4096;

                            var parts = std.mem.splitScalar(u8, server_first, ',');
                            while (parts.next()) |kv| {
                                if (std.mem.startsWith(u8, kv, "r=")) srv_nonce = kv[2..] else if (std.mem.startsWith(u8, kv, "s=")) salt_b64 = kv[2..] else if (std.mem.startsWith(u8, kv, "i=")) iter_cnt = std.fmt.parseInt(u32, kv[2..], 10) catch 4096;
                            }
                            if (!std.mem.startsWith(u8, srv_nonce, &scram_nonce)) return error.InvalidScramNonce;

                            const salt_len = try std.base64.standard.Decoder.calcSizeForSlice(salt_b64);
                            const salt_bytes = try self.alloc.alloc(u8, salt_len);
                            defer self.alloc.free(salt_bytes);
                            try std.base64.standard.Decoder.decode(salt_bytes, salt_b64);

                            var salted_pw: [32]u8 = undefined;
                            try std.crypto.pwhash.pbkdf2(&salted_pw, params.password, salt_bytes, iter_cnt, std.crypto.auth.hmac.sha2.HmacSha256);

                            var client_key: [32]u8 = undefined;
                            std.crypto.auth.hmac.sha2.HmacSha256.create(&client_key, "Client Key", &salted_pw);
                            var stored_key: [32]u8 = undefined;
                            std.crypto.hash.sha2.Sha256.hash(&client_key, &stored_key, .{});
                            var server_key: [32]u8 = undefined;
                            std.crypto.auth.hmac.sha2.HmacSha256.create(&server_key, "Server Key", &salted_pw);

                            const client_final_wo = try std.fmt.allocPrint(self.alloc, "c=biws,r={s}", .{srv_nonce});
                            defer self.alloc.free(client_final_wo);
                            const auth_msg = try std.fmt.allocPrint(self.alloc, "{s},{s},{s}", .{ bare, server_first, client_final_wo });
                            defer self.alloc.free(auth_msg);

                            var client_sig: [32]u8 = undefined;
                            std.crypto.auth.hmac.sha2.HmacSha256.create(&client_sig, auth_msg, &stored_key);
                            std.crypto.auth.hmac.sha2.HmacSha256.create(&scram_server_sig, auth_msg, &server_key);
                            have_scram_sig = true;

                            var proof: [32]u8 = undefined;
                            for (0..32) |i| proof[i] = client_key[i] ^ client_sig[i];
                            var proof_b64: [44]u8 = undefined;
                            _ = std.base64.standard.Encoder.encode(&proof_b64, &proof);

                            const client_final = try std.fmt.allocPrint(self.alloc, "{s},p={s}", .{ client_final_wo, proof_b64 });
                            defer self.alloc.free(client_final);

                            var pbuf: std.ArrayList(u8) = .empty;
                            defer pbuf.deinit(self.alloc);
                            try pbuf.append(self.alloc, 'p');
                            try pbuf.appendSlice(self.alloc, &[_]u8{ 0, 0, 0, 0 });
                            try pbuf.appendSlice(self.alloc, client_final);
                            std.mem.writeInt(u32, pbuf.items[1..5], @intCast(pbuf.items.len - 1), .big);
                            try self.writeAll(pbuf.items);
                        },
                        12 => {
                            // AuthenticationSASLFinal
                            if (have_scram_sig and msg.body.len > 6 and std.mem.startsWith(u8, msg.body[4..], "v=")) {
                                var expected_b64: [44]u8 = undefined;
                                _ = std.base64.standard.Encoder.encode(&expected_b64, &scram_server_sig);
                                if (!std.mem.eql(u8, msg.body[6..], &expected_b64)) {
                                    return error.ScramServerVerifyFailed;
                                }
                            }
                        },
                        else => return error.UnsupportedAuthMethod,
                    }
                },
                'S', 'K', 'N' => {}, // ParameterStatus, BackendKeyData, NoticeResponse
                'Z' => return, // ReadyForQuery
                'E' => return error.PostgresAuthFailed,
                else => {},
            }
        }
    }

    fn sendPasswordMsg(self: *PgConn, pw: []const u8) !void {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(self.alloc);
        try buf.append(self.alloc, 'p');
        try buf.appendSlice(self.alloc, &[_]u8{ 0, 0, 0, 0 });
        try buf.appendSlice(self.alloc, pw);
        try buf.append(self.alloc, 0);
        std.mem.writeInt(u32, buf.items[1..5], @intCast(buf.items.len - 1), .big);
        try self.writeAll(buf.items);
    }

    fn execSimple(self: *PgConn, sql: []const u8) !PgResult {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(self.alloc);
        try buf.append(self.alloc, 'Q');
        try buf.appendSlice(self.alloc, &[_]u8{ 0, 0, 0, 0 });
        try buf.appendSlice(self.alloc, sql);
        try buf.append(self.alloc, 0);
        std.mem.writeInt(u32, buf.items[1..5], @intCast(buf.items.len - 1), .big);
        try self.writeAll(buf.items);
        return self.readUntilReady();
    }

    fn queryParams(self: *PgConn, sql: []const u8, params: []const ?[]const u8) !PgResult {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(self.alloc);

        // Parse ('P'): unnamed statement, SQL, 0 param types
        {
            const start = buf.items.len;
            try buf.append(self.alloc, 'P');
            try buf.appendSlice(self.alloc, &[_]u8{ 0, 0, 0, 0 });
            try buf.append(self.alloc, 0); // unnamed stmt
            try buf.appendSlice(self.alloc, sql);
            try buf.append(self.alloc, 0);
            try buf.appendSlice(self.alloc, &[_]u8{ 0, 0 }); // 0 explicit param OIDs
            std.mem.writeInt(u32, buf.items[start + 1 ..][0..4], @intCast(buf.items.len - start - 1), .big);
        }

        // Bind ('B'): unnamed portal, unnamed stmt, 0 format codes (text), N params, 0 result formats (text)
        {
            const start = buf.items.len;
            try buf.append(self.alloc, 'B');
            try buf.appendSlice(self.alloc, &[_]u8{ 0, 0, 0, 0 });
            try buf.append(self.alloc, 0); // unnamed portal
            try buf.append(self.alloc, 0); // unnamed stmt
            try buf.appendSlice(self.alloc, &[_]u8{ 0, 0 }); // 0 param format codes (all text)
            var np_bytes: [2]u8 = undefined;
            std.mem.writeInt(u16, &np_bytes, @intCast(params.len), .big);
            try buf.appendSlice(self.alloc, &np_bytes);
            for (params) |p| {
                var len_bytes: [4]u8 = undefined;
                if (p) |val| {
                    std.mem.writeInt(i32, &len_bytes, @intCast(val.len), .big);
                    try buf.appendSlice(self.alloc, &len_bytes);
                    try buf.appendSlice(self.alloc, val);
                } else {
                    std.mem.writeInt(i32, &len_bytes, -1, .big);
                    try buf.appendSlice(self.alloc, &len_bytes);
                }
            }
            try buf.appendSlice(self.alloc, &[_]u8{ 0, 0 }); // 0 result format codes (all text)
            std.mem.writeInt(u32, buf.items[start + 1 ..][0..4], @intCast(buf.items.len - start - 1), .big);
        }

        // Execute ('E'): unnamed portal, 0 max rows (all)
        try buf.appendSlice(self.alloc, &[_]u8{ 'E', 0, 0, 0, 9, 0, 0, 0, 0, 0 });
        // Sync ('S')
        try buf.appendSlice(self.alloc, &[_]u8{ 'S', 0, 0, 0, 4 });

        try self.writeAll(buf.items);
        return self.readUntilReady();
    }

    fn readUntilReady(self: *PgConn) !PgResult {
        var rows: std.ArrayList([](?[]u8)) = .empty;
        errdefer {
            for (rows.items) |row| {
                for (row) |col| if (col) |s| self.alloc.free(s);
                self.alloc.free(row);
            }
            rows.deinit(self.alloc);
        }
        var cmd_tag: []u8 = try self.alloc.dupe(u8, "");
        errdefer self.alloc.free(cmd_tag);
        var sqlstate: ?[5]u8 = null;
        var err_msg: ?[]u8 = null;
        errdefer if (err_msg) |m| self.alloc.free(m);

        while (true) {
            const msg = try self.readMsg();
            defer self.alloc.free(msg.body);

            switch (msg.tag) {
                'D' => {
                    if (msg.body.len < 2) continue;
                    const ncols = std.mem.readInt(u16, msg.body[0..2], .big);
                    const row = try self.alloc.alloc(?[]u8, ncols);
                    @memset(row, null);
                    errdefer {
                        for (row) |col| if (col) |s| self.alloc.free(s);
                        self.alloc.free(row);
                    }
                    var pos: usize = 2;
                    for (0..ncols) |c| {
                        if (pos + 4 > msg.body.len) break;
                        const flen = std.mem.readInt(i32, msg.body[pos..][0..4], .big);
                        pos += 4;
                        if (flen >= 0) {
                            const ulen: usize = @intCast(flen);
                            if (pos + ulen <= msg.body.len) {
                                row[c] = try self.alloc.dupe(u8, msg.body[pos .. pos + ulen]);
                                pos += ulen;
                            }
                        }
                    }
                    try rows.append(self.alloc, row);
                },
                'C' => {
                    self.alloc.free(cmd_tag);
                    const z = std.mem.indexOfScalar(u8, msg.body, 0) orelse msg.body.len;
                    cmd_tag = try self.alloc.dupe(u8, msg.body[0..z]);
                },
                'E' => {
                    var pos: usize = 0;
                    while (pos < msg.body.len and msg.body[pos] != 0) {
                        const ftype = msg.body[pos];
                        pos += 1;
                        const end = std.mem.indexOfScalarPos(u8, msg.body, pos, 0) orelse msg.body.len;
                        const val = msg.body[pos..end];
                        pos = if (end < msg.body.len) end + 1 else end;
                        if (ftype == 'C' and val.len >= 5) {
                            sqlstate = val[0..5].*;
                        } else if (ftype == 'M' and err_msg == null) {
                            err_msg = try self.alloc.dupe(u8, val);
                        }
                    }
                },
                'Z' => {
                    return .{
                        .alloc = self.alloc,
                        .rows = try rows.toOwnedSlice(self.alloc),
                        .command_tag = cmd_tag,
                        .sqlstate = sqlstate,
                        .err_msg = err_msg,
                    };
                },
                else => {},
            }
        }
    }
};

/// Production PostgreSQL GraphStore backend (pure Zig PostgreSQL v3 wire protocol, zero C deps).
/// Supports SCRAM-SHA-256 / MD5 / cleartext / trust auth, recursive CTE subgraph locking inside
/// SERIALIZABLE transactions with automatic 40001 retry, and monotonic fencing tokens.
pub const PostgresStore = struct {
    alloc: Allocator,
    io: Io,
    url: []u8,
    conn: PgConn,
    clock_skew_sec: i64 = 0,
    mu: Io.Mutex = .init,

    pub fn init(alloc: Allocator, io: Io, url: []const u8) !*PostgresStore {
        const self = try alloc.create(PostgresStore);
        errdefer alloc.destroy(self);

        const url_copy = try alloc.dupe(u8, url);
        errdefer alloc.free(url_copy);

        const conn = try PgConn.connect(alloc, io, url_copy);
        self.* = .{
            .alloc = alloc,
            .io = io,
            .url = url_copy,
            .conn = conn,
        };
        errdefer self.conn.deinit();

        try self.configureSessionAndClock();

        var res = try self.conn.execSimple(schema_sql);
        defer res.deinit();
        if (res.sqlstate != null) return error.DatabaseError;

        return self;
    }

    pub fn deinit(self: *PostgresStore) void {
        self.conn.deinit();
        self.alloc.free(self.url);
        self.alloc.destroy(self);
    }

    fn localNowSeconds(io: Io) i64 {
        const ts = Io.Clock.real.now(io);
        return @intCast(@divTrunc(ts.nanoseconds, std.time.ns_per_s));
    }

    fn configureSessionAndClock(self: *PostgresStore) !void {
        // Figma Postgres scaling hygiene: always bound lock waits and query execution time
        // so a single slow query or lock pile-up never exhausts connection capacity.
        {
            var rto = try self.conn.execSimple("SET lock_timeout = '5s'; SET statement_timeout = '30s';");
            defer rto.deinit();
        }
        // Calibrate server-vs-client clock skew so leases and idempotency expiries follow
        // PostgreSQL's authoritative clock even if a runner host drifts.
        if (self.conn.execSimple("SELECT EXTRACT(EPOCH FROM clock_timestamp())::bigint")) |res_val| {
            var rclk = res_val;
            defer rclk.deinit();
            if (rclk.sqlstate == null and rclk.rows.len > 0 and rclk.rows[0].len > 0 and rclk.rows[0][0] != null) {
                const srv_now = std.fmt.parseInt(i64, rclk.rows[0][0].?, 10) catch 0;
                if (srv_now >= 1_000_000_000) {
                    const loc_now = localNowSeconds(self.io);
                    self.clock_skew_sec = srv_now - loc_now;
                }
            }
        } else |_| {}
    }

    /// Compensates client-clock skew for real epoch timestamps while preserving synthetic test timestamps.
    fn adjustNow(self: *const PostgresStore, now_sec: i64) i64 {
        if (now_sec >= 1_000_000_000) return now_sec + self.clock_skew_sec;
        return now_sec;
    }

    fn reconnectLocked(self: *PostgresStore) !void {
        self.conn.deinit();
        self.conn = try PgConn.connect(self.alloc, self.io, self.url);
        try self.configureSessionAndClock();
    }

    fn execSimpleRetry(self: *PostgresStore, sql: []const u8) !PgResult {
        return self.conn.execSimple(sql) catch {
            try self.reconnectLocked();
            return try self.conn.execSimple(sql);
        };
    }

    fn queryParamsRetry(self: *PostgresStore, sql: []const u8, params: []const ?[]const u8) !PgResult {
        return self.conn.queryParams(sql, params) catch {
            try self.reconnectLocked();
            return try self.conn.queryParams(sql, params);
        };
    }

    pub fn graphStore(self: *PostgresStore) gs.GraphStore {
        return .{
            .ptr = self,
            .vtable = &vtable,
        };
    }

    const vtable = gs.GraphStore.VTable{
        .deinit = deinitImpl,
        .upsertNode = upsertNodeImpl,
        .upsertNodesBatch = upsertNodesBatchImpl,
        .getNode = getNodeImpl,
        .listNodes = listNodesImpl,
        .listNodesByAccount = listNodesByAccountImpl,
        .replaceEdgesForNode = replaceEdgesForNodeImpl,
        .replaceEdgesBatch = replaceEdgesBatchImpl,
        .listEdges = listEdgesImpl,
        .computeSubgraph = computeSubgraphImpl,
        .acquireSubgraphLease = acquireSubgraphLeaseImpl,
        .renewLease = renewLeaseImpl,
        .releaseLease = releaseLeaseImpl,
        .beginApplyIntent = beginApplyIntentImpl,
        .commitApplyIntent = commitApplyIntentImpl,
        .listExpiredInFlight = listExpiredInFlightImpl,
        .reconcileNodeState = reconcileNodeStateImpl,
        .markNodeStatus = markNodeStatusImpl,
        .updateObservedState = updateObservedStateImpl,
        .beginIdempotencyKey = beginIdempotencyKeyImpl,
        .renewIdempotencyKey = renewIdempotencyKeyImpl,
        .completeIdempotencyKey = completeIdempotencyKeyImpl,
        .hasActiveLeases = hasActiveLeasesImpl,
    };

    fn deinitImpl(ptr: *anyopaque) void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.deinit();
    }

    fn fmtInt(buf: *[32]u8, v: i64) []const u8 {
        return std.fmt.bufPrint(buf, "{d}", .{v}) catch "0";
    }

    fn buildPgTextArrayLiteral(alloc: Allocator, items: []const []const u8) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(alloc);
        try out.append(alloc, '{');
        for (items, 0..) |s, i| {
            if (i > 0) try out.append(alloc, ',');
            try out.append(alloc, '"');
            for (s) |ch| {
                if (ch == '"' or ch == '\\') try out.append(alloc, '\\');
                try out.append(alloc, ch);
            }
            try out.append(alloc, '"');
        }
        try out.append(alloc, '}');
        return try out.toOwnedSlice(alloc);
    }

    fn rowToNode(alloc: Allocator, row: [](?[]u8), offset: usize) gs.StoreError!gs.NodeRecord {
        if (row.len < offset + 13) return error.DatabaseError;
        const node_id = try alloc.dupe(u8, row[offset + 0] orelse "");
        errdefer alloc.free(node_id);
        const account_id = try alloc.dupe(u8, row[offset + 1] orelse "");
        errdefer alloc.free(account_id);
        const region = try alloc.dupe(u8, row[offset + 2] orelse "");
        errdefer alloc.free(region);
        const provider_key = try alloc.dupe(u8, row[offset + 3] orelse "");
        errdefer alloc.free(provider_key);
        const type_name = try alloc.dupe(u8, row[offset + 4] orelse "");
        errdefer alloc.free(type_name);
        const schema_ver = std.fmt.parseInt(i64, row[offset + 5] orelse "0", 10) catch 0;
        const desired_cfg = if (row[offset + 6]) |s| try alloc.dupe(u8, s) else null;
        errdefer if (desired_cfg) |s| alloc.free(s);
        const live_state = if (row[offset + 7]) |s| try alloc.dupe(u8, s) else null;
        errdefer if (live_state) |s| alloc.free(s);
        const priv_blob = if (row[offset + 8]) |s| try alloc.dupe(u8, s) else null;
        errdefer if (priv_blob) |s| alloc.free(s);
        const ident_json = if (row[offset + 9]) |s| try alloc.dupe(u8, s) else null;
        errdefer if (ident_json) |s| alloc.free(s);
        const status = gs.NodeStatus.fromString(row[offset + 10] orelse "CLEAN");
        const fence = std.fmt.parseInt(i64, row[offset + 11] orelse "0", 10) catch 0;
        const last_obs = std.fmt.parseInt(i64, row[offset + 12] orelse "0", 10) catch 0;

        return .{
            .node_id = node_id,
            .account_id = account_id,
            .region = region,
            .provider_key = provider_key,
            .type_name = type_name,
            .schema_version = schema_ver,
            .desired_config_json = desired_cfg,
            .live_state_json = live_state,
            .private_state_blob = priv_blob,
            .identity_json = ident_json,
            .status = status,
            .fencing_token = fence,
            .last_observed_at = last_obs,
        };
    }

    const upsert_node_sql =
        \\INSERT INTO nodes (
        \\  node_id, account_id, region, provider_key, type_name, schema_version,
        \\  desired_config_json, live_state_json, private_state_blob, identity_json,
        \\  status, fencing_token, last_observed_at
        \\) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
        \\ON CONFLICT(node_id) DO UPDATE SET
        \\  account_id = EXCLUDED.account_id,
        \\  region = EXCLUDED.region,
        \\  provider_key = EXCLUDED.provider_key,
        \\  type_name = EXCLUDED.type_name,
        \\  schema_version = CASE WHEN EXCLUDED.schema_version > 0 THEN EXCLUDED.schema_version ELSE nodes.schema_version END,
        \\  desired_config_json = COALESCE(EXCLUDED.desired_config_json, nodes.desired_config_json),
        \\  live_state_json = COALESCE(EXCLUDED.live_state_json, nodes.live_state_json),
        \\  private_state_blob = COALESCE(EXCLUDED.private_state_blob, nodes.private_state_blob),
        \\  identity_json = COALESCE(EXCLUDED.identity_json, nodes.identity_json),
        \\  status = CASE WHEN nodes.status = 'IN_FLIGHT' THEN nodes.status ELSE EXCLUDED.status END,
        \\  fencing_token = GREATEST(nodes.fencing_token, EXCLUDED.fencing_token),
        \\  last_observed_at = CASE WHEN EXCLUDED.last_observed_at > 0 THEN EXCLUDED.last_observed_at ELSE nodes.last_observed_at END
    ;

    fn execUpsertNodeUnlocked(self: *PostgresStore, node: gs.NodeRecord, allow_retry: bool) gs.StoreError!void {
        var b1: [32]u8 = undefined;
        var b2: [32]u8 = undefined;
        var b3: [32]u8 = undefined;
        const params = [_]?[]const u8{
            node.node_id,
            node.account_id,
            node.region,
            node.provider_key,
            node.type_name,
            fmtInt(&b1, node.schema_version),
            node.desired_config_json,
            node.live_state_json,
            node.private_state_blob,
            node.identity_json,
            node.status.toString(),
            fmtInt(&b2, node.fencing_token),
            fmtInt(&b3, node.last_observed_at),
        };
        var res = (if (allow_retry)
            self.queryParamsRetry(upsert_node_sql, &params)
        else
            self.conn.queryParams(upsert_node_sql, &params)) catch return error.DatabaseError;
        defer res.deinit();
        if (res.sqlstate != null) return error.DatabaseError;
    }

    fn upsertNodeImpl(ptr: *anyopaque, node: gs.NodeRecord) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.execUpsertNodeUnlocked(node, true);
    }

    fn upsertNodesBatchImpl(ptr: *anyopaque, nodes: []const gs.NodeRecord) gs.StoreError!void {
        if (nodes.len == 0) return;
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        var rbeg = self.execSimpleRetry("BEGIN") catch return error.DatabaseError;
        defer rbeg.deinit();
        errdefer self.rollbackQuiet();
        for (nodes) |n| try self.execUpsertNodeUnlocked(n, false);
        var rcom = self.conn.execSimple("COMMIT") catch return error.DatabaseError;
        defer rcom.deinit();
        if (rcom.sqlstate != null) return error.DatabaseError;
    }

    fn getNodeImpl(ptr: *anyopaque, alloc: Allocator, node_id: []const u8) gs.StoreError!?gs.NodeRecord {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const sql =
            \\SELECT node_id, account_id, region, provider_key, type_name, schema_version,
            \\       desired_config_json, live_state_json, private_state_blob, identity_json,
            \\       status, fencing_token, last_observed_at
            \\FROM nodes WHERE node_id = $1
        ;
        const params = [_]?[]const u8{node_id};
        var res = self.queryParamsRetry(sql, &params) catch return error.DatabaseError;
        defer res.deinit();
        if (res.sqlstate != null) return error.DatabaseError;
        if (res.rows.len == 0) return null;
        return try rowToNode(alloc, res.rows[0], 0);
    }

    fn listNodesImpl(ptr: *anyopaque, alloc: Allocator) gs.StoreError![]gs.NodeRecord {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const sql =
            \\SELECT node_id, account_id, region, provider_key, type_name, schema_version,
            \\       desired_config_json, live_state_json, private_state_blob, identity_json,
            \\       status, fencing_token, last_observed_at
            \\FROM nodes ORDER BY node_id
        ;
        var res = self.execSimpleRetry(sql) catch return error.DatabaseError;
        defer res.deinit();
        if (res.sqlstate != null) return error.DatabaseError;

        var list: std.ArrayList(gs.NodeRecord) = .empty;
        errdefer {
            for (list.items) |*n| n.deinit(alloc);
            list.deinit(alloc);
        }
        for (res.rows) |row| try list.append(alloc, try rowToNode(alloc, row, 0));
        return try list.toOwnedSlice(alloc);
    }

    fn listNodesByAccountImpl(ptr: *anyopaque, alloc: Allocator, account_id: []const u8) gs.StoreError![]gs.NodeRecord {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const sql =
            \\SELECT node_id, account_id, region, provider_key, type_name, schema_version,
            \\       desired_config_json, live_state_json, private_state_blob, identity_json,
            \\       status, fencing_token, last_observed_at
            \\FROM nodes WHERE account_id = $1 ORDER BY node_id
        ;
        const params = [_]?[]const u8{account_id};
        var res = self.queryParamsRetry(sql, &params) catch return error.DatabaseError;
        defer res.deinit();
        if (res.sqlstate != null) return error.DatabaseError;

        var list: std.ArrayList(gs.NodeRecord) = .empty;
        errdefer {
            for (list.items) |*n| n.deinit(alloc);
            list.deinit(alloc);
        }
        for (res.rows) |row| try list.append(alloc, try rowToNode(alloc, row, 0));
        return try list.toOwnedSlice(alloc);
    }

    fn replaceEdgesForNodeImpl(ptr: *anyopaque, to_node_id: []const u8, edges: []const gs.EdgeRecord) gs.StoreError!void {
        const ids = [_][]const u8{to_node_id};
        return replaceEdgesBatchImpl(ptr, &ids, edges);
    }

    fn replaceEdgesBatchImpl(ptr: *anyopaque, to_node_ids: []const []const u8, edges: []const gs.EdgeRecord) gs.StoreError!void {
        if (to_node_ids.len == 0 and edges.len == 0) return;
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        var rbeg = self.execSimpleRetry("BEGIN") catch return error.DatabaseError;
        defer rbeg.deinit();
        errdefer self.rollbackQuiet();

        if (to_node_ids.len > 0) {
            const arr = buildPgTextArrayLiteral(self.alloc, to_node_ids) catch return error.OutOfMemory;
            defer self.alloc.free(arr);
            const p = [_]?[]const u8{arr};
            var rdel = self.conn.queryParams("DELETE FROM edges WHERE to_node_id = ANY($1::text[])", &p) catch return error.DatabaseError;
            defer rdel.deinit();
            if (rdel.sqlstate != null) return error.DatabaseError;
        }
        for (edges) |e| {
            const p = [_]?[]const u8{ e.from_node_id, e.to_node_id, e.edge_kind, e.ref_path };
            var rins = self.conn.queryParams(
                "INSERT INTO edges (from_node_id, to_node_id, edge_kind, ref_path) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
                &p,
            ) catch return error.DatabaseError;
            defer rins.deinit();
            if (rins.sqlstate != null) return error.DatabaseError;
        }
        var rcom = self.conn.execSimple("COMMIT") catch return error.DatabaseError;
        defer rcom.deinit();
        if (rcom.sqlstate != null) return error.DatabaseError;
    }

    fn listEdgesImpl(ptr: *anyopaque, alloc: Allocator) gs.StoreError![]gs.EdgeRecord {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        var res = self.execSimpleRetry("SELECT from_node_id, to_node_id, edge_kind, ref_path FROM edges ORDER BY from_node_id, to_node_id") catch return error.DatabaseError;
        defer res.deinit();
        if (res.sqlstate != null) return error.DatabaseError;

        var list: std.ArrayList(gs.EdgeRecord) = .empty;
        errdefer {
            for (list.items) |*e| e.deinit(alloc);
            list.deinit(alloc);
        }
        for (res.rows) |row| {
            if (row.len < 4) continue;
            const from_id = try alloc.dupe(u8, row[0] orelse "");
            errdefer alloc.free(from_id);
            const to_id = try alloc.dupe(u8, row[1] orelse "");
            errdefer alloc.free(to_id);
            const kind = try alloc.dupe(u8, row[2] orelse "");
            errdefer alloc.free(kind);
            const rpath = try alloc.dupe(u8, row[3] orelse "");
            try list.append(alloc, .{
                .from_node_id = from_id,
                .to_node_id = to_id,
                .edge_kind = kind,
                .ref_path = rpath,
            });
        }
        return try list.toOwnedSlice(alloc);
    }

    fn computeSubgraphUnlocked(self: *PostgresStore, alloc: Allocator, seed_node_ids: []const []const u8) gs.StoreError![][]const u8 {
        if (seed_node_ids.len == 0) return try alloc.alloc([]const u8, 0);
        const arr = buildPgTextArrayLiteral(self.alloc, seed_node_ids) catch return error.OutOfMemory;
        defer self.alloc.free(arr);
        const sql =
            \\WITH RECURSIVE sub(node_id) AS (
            \\  SELECT unnest($1::text[])
            \\  UNION
            \\  SELECT e.to_node_id FROM edges e JOIN sub s ON e.from_node_id = s.node_id
            \\)
            \\SELECT DISTINCT node_id FROM sub ORDER BY node_id
        ;
        const p = [_]?[]const u8{arr};
        var res = self.conn.queryParams(sql, &p) catch return error.DatabaseError;
        defer res.deinit();
        if (res.sqlstate != null) return error.DatabaseError;

        var out: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (out.items) |id| alloc.free(id);
            out.deinit(alloc);
        }
        for (res.rows) |row| {
            if (row.len > 0 and row[0] != null) {
                try out.append(alloc, try alloc.dupe(u8, row[0].?));
            }
        }
        return try out.toOwnedSlice(alloc);
    }

    fn computeSubgraphImpl(ptr: *anyopaque, alloc: Allocator, seed_node_ids: []const []const u8) gs.StoreError![][]const u8 {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.computeSubgraphUnlocked(alloc, seed_node_ids);
    }

    fn acquireSubgraphLeaseImpl(
        ptr: *anyopaque,
        alloc: Allocator,
        seed_node_ids: []const []const u8,
        run_id: []const u8,
        now_sec: i64,
        ttl_sec: i64,
    ) gs.StoreError!gs.LeaseResult {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const eff_now = self.adjustNow(now_sec);
        const expires_at = eff_now + ttl_sec;
        var now_buf: [32]u8 = undefined;
        var exp_buf: [32]u8 = undefined;
        const now_s = fmtInt(&now_buf, eff_now);
        const exp_s = fmtInt(&exp_buf, expires_at);

        var attempt: usize = 0;
        while (attempt < 6) : (attempt += 1) {
            var rbeg = self.execSimpleRetry("BEGIN ISOLATION LEVEL SERIALIZABLE") catch return error.DatabaseError;
            defer rbeg.deinit();
            if (rbeg.sqlstate != null) return error.DatabaseError;

            // 1. Compute transitive dependent subgraph via recursive CTE
            const subgraph = self.computeSubgraphUnlocked(alloc, seed_node_ids) catch |err| {
                self.rollbackQuiet();
                return err;
            };
            errdefer {
                for (subgraph) |id| alloc.free(id);
                alloc.free(subgraph);
            }

            if (subgraph.len == 0) {
                var rc = self.conn.execSimple("COMMIT") catch return error.DatabaseError;
                defer rc.deinit();
                return .{ .fencing_token = 0, .locked_node_ids = subgraph, .expires_at = expires_at };
            }

            const sub_arr = buildPgTextArrayLiteral(self.alloc, subgraph) catch {
                self.rollbackQuiet();
                return error.OutOfMemory;
            };
            defer self.alloc.free(sub_arr);

            // 2. Prune expired leases scoped ONLY to our subgraph (zero contention with disjoint teams)
            {
                const p = [_]?[]const u8{ sub_arr, now_s };
                var rdel = self.conn.queryParams(
                    "DELETE FROM leases WHERE node_id = ANY($1::text[]) AND expires_at <= $2::bigint",
                    &p,
                ) catch {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rdel.deinit();
                if (rdel.isSerializationRetry()) {
                    self.rollbackQuiet();
                    for (subgraph) |id| alloc.free(id);
                    alloc.free(subgraph);
                    continue;
                }
                if (rdel.sqlstate != null) {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                }
            }

            // 3. Check for active conflicting leases across the entire dirty subgraph + dependents
            {
                const p = [_]?[]const u8{ sub_arr, now_s, run_id };
                var rchk = self.conn.queryParams(
                    "SELECT node_id FROM leases WHERE node_id = ANY($1::text[]) AND expires_at > $2::bigint AND run_id <> $3 LIMIT 1",
                    &p,
                ) catch {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rchk.deinit();
                if (rchk.isSerializationRetry()) {
                    self.rollbackQuiet();
                    for (subgraph) |id| alloc.free(id);
                    alloc.free(subgraph);
                    continue;
                }
                if (rchk.sqlstate != null) {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                }
                if (rchk.rows.len > 0) {
                    self.rollbackQuiet();
                    return error.SubgraphLocked;
                }
            }

            // 4. Compute globally strictly monotonic fencing token
            var new_tok: i64 = 1;
            {
                const p = [_]?[]const u8{sub_arr};
                var rmax = self.conn.queryParams(
                    \\SELECT GREATEST(
                    \\  nextval('substate_fencing_seq'),
                    \\  COALESCE((SELECT MAX(fencing_token) FROM nodes WHERE node_id = ANY($1::text[])), 0) + 1,
                    \\  COALESCE((SELECT MAX(fencing_token) FROM leases WHERE node_id = ANY($1::text[])), 0) + 1
                    \\)
                , &p) catch {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rmax.deinit();
                if (rmax.isSerializationRetry()) {
                    self.rollbackQuiet();
                    for (subgraph) |id| alloc.free(id);
                    alloc.free(subgraph);
                    continue;
                }
                if (rmax.sqlstate != null) {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                }
                if (rmax.rows.len > 0 and rmax.rows[0].len > 0 and rmax.rows[0][0] != null) {
                    new_tok = std.fmt.parseInt(i64, rmax.rows[0][0].?, 10) catch 1;
                }
            }
            var tok_buf: [32]u8 = undefined;
            const tok_s = fmtInt(&tok_buf, new_tok);

            // 5. Acquire leases & advance fencing_token atomically
            {
                const p = [_]?[]const u8{ sub_arr, run_id, tok_s, exp_s };
                var rins = self.conn.queryParams(
                    \\INSERT INTO leases (node_id, run_id, fencing_token, expires_at)
                    \\SELECT u, $2, $3::bigint, $4::bigint FROM unnest($1::text[]) AS u
                    \\ON CONFLICT(node_id) DO UPDATE SET run_id = EXCLUDED.run_id, fencing_token = EXCLUDED.fencing_token, expires_at = EXCLUDED.expires_at
                , &p) catch {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rins.deinit();
                if (rins.isSerializationRetry()) {
                    self.rollbackQuiet();
                    for (subgraph) |id| alloc.free(id);
                    alloc.free(subgraph);
                    continue;
                }
                if (rins.sqlstate != null) {
                    // Unique violation (23505) under concurrent lease race -> SubgraphLocked
                    if (rins.sqlstate) |st| {
                        if (std.mem.eql(u8, &st, "23505")) {
                            self.rollbackQuiet();
                            return error.SubgraphLocked;
                        }
                    }
                    self.rollbackQuiet();
                    return error.DatabaseError;
                }
            }
            {
                const p = [_]?[]const u8{ tok_s, sub_arr };
                var rupd = self.conn.queryParams(
                    "UPDATE nodes SET fencing_token = $1::bigint WHERE node_id = ANY($2::text[])",
                    &p,
                ) catch {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rupd.deinit();
                if (rupd.isSerializationRetry()) {
                    self.rollbackQuiet();
                    for (subgraph) |id| alloc.free(id);
                    alloc.free(subgraph);
                    continue;
                }
                if (rupd.sqlstate != null) {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                }
            }

            var rcom = self.conn.execSimple("COMMIT") catch {
                self.rollbackQuiet();
                return error.DatabaseError;
            };
            defer rcom.deinit();
            if (rcom.isSerializationRetry()) {
                for (subgraph) |id| alloc.free(id);
                alloc.free(subgraph);
                continue;
            }
            if (rcom.sqlstate != null) return error.DatabaseError;

            return .{
                .fencing_token = new_tok,
                .locked_node_ids = subgraph,
                .expires_at = expires_at,
            };
        }
        return error.SubgraphLocked;
    }

    fn rollbackQuiet(self: *PostgresStore) void {
        var r = self.conn.execSimple("ROLLBACK") catch null;
        if (r) |*res| res.deinit();
    }

    fn renewLeaseImpl(ptr: *anyopaque, run_id: []const u8, fencing_token: i64, now_sec: i64, ttl_sec: i64) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const eff_now = self.adjustNow(now_sec);
        var exp_b: [32]u8 = undefined;
        var tok_b: [32]u8 = undefined;
        var now_b: [32]u8 = undefined;
        const p = [_]?[]const u8{ fmtInt(&exp_b, eff_now + ttl_sec), run_id, fmtInt(&tok_b, fencing_token), fmtInt(&now_b, eff_now) };
        var res = self.queryParamsRetry(
            "UPDATE leases SET expires_at = $1::bigint WHERE run_id = $2 AND fencing_token = $3::bigint AND expires_at > $4::bigint",
            &p,
        ) catch return error.DatabaseError;
        defer res.deinit();
        if (res.sqlstate != null) return error.DatabaseError;
        if (res.rowsAffected() == 0) return error.LeaseExpiredOrMissing;
    }

    fn releaseLeaseImpl(ptr: *anyopaque, run_id: []const u8) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const p = [_]?[]const u8{run_id};
        var res = self.queryParamsRetry("DELETE FROM leases WHERE run_id = $1", &p) catch return error.DatabaseError;
        defer res.deinit();
        if (res.sqlstate != null) return error.DatabaseError;
    }

    fn beginApplyIntentImpl(
        ptr: *anyopaque,
        intent_id: []const u8,
        run_id: []const u8,
        node_id: []const u8,
        fencing_token: i64,
        operation: gs.WalOperation,
        planned_state_json: ?[]const u8,
        now_sec: i64,
    ) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const eff_now = self.adjustNow(now_sec);
        var tok_b: [32]u8 = undefined;
        var now_b: [32]u8 = undefined;
        const tok_s = fmtInt(&tok_b, fencing_token);
        const now_s = fmtInt(&now_b, eff_now);

        var rbeg = self.execSimpleRetry("BEGIN") catch return error.DatabaseError;
        defer rbeg.deinit();
        errdefer self.rollbackQuiet();

        // 1. Verify active lease matches run_id and fencing_token
        {
            const p = [_]?[]const u8{ node_id, run_id, tok_s, now_s };
            var rchk = self.conn.queryParams(
                "SELECT 1 FROM leases WHERE node_id = $1 AND run_id = $2 AND fencing_token = $3::bigint AND expires_at > $4::bigint",
                &p,
            ) catch return error.DatabaseError;
            defer rchk.deinit();
            if (rchk.sqlstate != null) return error.DatabaseError;
            if (rchk.rows.len == 0) {
                self.rollbackQuiet();
                return error.LeaseExpiredOrMissing;
            }
        }

        // 2. Fenced status update -> IN_FLIGHT
        {
            const p = [_]?[]const u8{ node_id, tok_s };
            var rupd = self.conn.queryParams(
                "UPDATE nodes SET status = 'IN_FLIGHT' WHERE node_id = $1 AND fencing_token = $2::bigint",
                &p,
            ) catch return error.DatabaseError;
            defer rupd.deinit();
            if (rupd.sqlstate != null) return error.DatabaseError;
            if (rupd.rowsAffected() == 0) {
                self.rollbackQuiet();
                return error.FencingTokenMismatch;
            }
        }

        // 3. Insert WAL intent
        {
            const p = [_]?[]const u8{ intent_id, run_id, node_id, operation.toString(), planned_state_json, now_s };
            var rins = self.conn.queryParams(
                "INSERT INTO wal_intents (intent_id, run_id, node_id, operation, planned_state_json, started_at, completed_at) VALUES ($1,$2,$3,$4,$5,$6::bigint,NULL)",
                &p,
            ) catch return error.DatabaseError;
            defer rins.deinit();
            if (rins.sqlstate != null) return error.DatabaseError;
        }

        var rcom = self.conn.execSimple("COMMIT") catch return error.DatabaseError;
        defer rcom.deinit();
        if (rcom.sqlstate != null) return error.DatabaseError;
    }

    fn commitApplyIntentImpl(
        ptr: *anyopaque,
        intent_id: []const u8,
        node_id: []const u8,
        fencing_token: i64,
        applied_config_json: ?[]const u8,
        new_state_json: ?[]const u8,
        private_state_blob: ?[]const u8,
        identity_json: ?[]const u8,
        schema_version: i64,
        now_sec: i64,
    ) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const eff_now = self.adjustNow(now_sec);
        var tok_b: [32]u8 = undefined;
        var sv_b: [32]u8 = undefined;
        var now_b: [32]u8 = undefined;
        const tok_s = fmtInt(&tok_b, fencing_token);
        const sv_s = fmtInt(&sv_b, schema_version);
        const now_s = fmtInt(&now_b, eff_now);

        var rbeg = self.execSimpleRetry("BEGIN") catch return error.DatabaseError;
        defer rbeg.deinit();
        errdefer self.rollbackQuiet();

        {
            const p = [_]?[]const u8{
                applied_config_json,
                new_state_json,
                private_state_blob,
                identity_json,
                sv_s,
                now_s,
                node_id,
                tok_s,
            };
            var rupd = self.conn.queryParams(
                \\UPDATE nodes
                \\SET desired_config_json = $1, live_state_json = $2, private_state_blob = $3,
                \\    identity_json = $4, schema_version = $5::bigint, status = 'CLEAN', last_observed_at = $6::bigint
                \\WHERE node_id = $7 AND fencing_token = $8::bigint
            , &p) catch return error.DatabaseError;
            defer rupd.deinit();
            if (rupd.sqlstate != null) return error.DatabaseError;
            if (rupd.rowsAffected() == 0) {
                self.rollbackQuiet();
                return error.FencingTokenMismatch;
            }
        }

        {
            const p = [_]?[]const u8{ now_s, intent_id };
            var rwal = self.conn.queryParams(
                "UPDATE wal_intents SET completed_at = $1::bigint WHERE intent_id = $2",
                &p,
            ) catch return error.DatabaseError;
            defer rwal.deinit();
            if (rwal.sqlstate != null) return error.DatabaseError;
        }

        var rcom = self.conn.execSimple("COMMIT") catch return error.DatabaseError;
        defer rcom.deinit();
        if (rcom.sqlstate != null) return error.DatabaseError;
    }

    fn listExpiredInFlightImpl(ptr: *anyopaque, alloc: Allocator, now_sec: i64) gs.StoreError![]gs.InFlightRecord {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const eff_now = self.adjustNow(now_sec);
        var now_b: [32]u8 = undefined;
        const p = [_]?[]const u8{fmtInt(&now_b, eff_now)};
        const sql =
            \\SELECT n.node_id, n.account_id, n.region, n.provider_key, n.type_name, n.schema_version,
            \\       n.desired_config_json, n.live_state_json, n.private_state_blob, n.identity_json,
            \\       n.status, n.fencing_token, n.last_observed_at,
            \\       w.intent_id, w.run_id, w.operation, w.planned_state_json, COALESCE(w.started_at, 0)
            \\FROM nodes n
            \\LEFT JOIN leases l ON l.node_id = n.node_id
            \\LEFT JOIN wal_intents w ON w.intent_id = (
            \\    SELECT w2.intent_id FROM wal_intents w2
            \\    WHERE w2.node_id = n.node_id AND w2.completed_at IS NULL
            \\    ORDER BY w2.started_at DESC LIMIT 1
            \\)
            \\WHERE n.status IN ('IN_FLIGHT', 'RECONCILE_NEEDED')
            \\  AND (l.expires_at IS NULL OR l.expires_at <= $1::bigint)
            \\ORDER BY n.node_id
        ;
        var res = self.queryParamsRetry(sql, &p) catch return error.DatabaseError;
        defer res.deinit();
        if (res.sqlstate != null) return error.DatabaseError;

        var out: std.ArrayList(gs.InFlightRecord) = .empty;
        errdefer {
            for (out.items) |*r| r.deinit(alloc);
            out.deinit(alloc);
        }
        for (res.rows) |row| {
            if (row.len < 18) continue;
            var node = try rowToNode(alloc, row, 0);
            errdefer node.deinit(alloc);
            const intent_id = if (row[13]) |s| try alloc.dupe(u8, s) else null;
            errdefer if (intent_id) |s| alloc.free(s);
            const run_id = if (row[14]) |s| try alloc.dupe(u8, s) else null;
            errdefer if (run_id) |s| alloc.free(s);
            const op = gs.WalOperation.fromString(row[15] orelse "CREATE");
            const planned = if (row[16]) |s| try alloc.dupe(u8, s) else null;
            errdefer if (planned) |s| alloc.free(s);
            const started = std.fmt.parseInt(i64, row[17] orelse "0", 10) catch 0;

            try out.append(alloc, .{
                .node = node,
                .intent_id = intent_id,
                .run_id = run_id,
                .operation = op,
                .planned_state_json = planned,
                .started_at = started,
            });
        }
        return try out.toOwnedSlice(alloc);
    }

    fn reconcileNodeStateImpl(
        ptr: *anyopaque,
        node_id: []const u8,
        intent_id: ?[]const u8,
        owner_run_id: ?[]const u8,
        live_state_json: ?[]const u8,
        private_state_blob: ?[]const u8,
        identity_json: ?[]const u8,
        status: gs.NodeStatus,
        now_sec: i64,
    ) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const eff_now = self.adjustNow(now_sec);
        var now_b: [32]u8 = undefined;
        const now_s = fmtInt(&now_b, eff_now);

        var attempt: usize = 0;
        while (attempt < 6) : (attempt += 1) {
            var rbeg = self.execSimpleRetry("BEGIN ISOLATION LEVEL SERIALIZABLE") catch return error.DatabaseError;
            defer rbeg.deinit();
            if (rbeg.sqlstate != null) return error.DatabaseError;

            // Refuse to reconcile if another active runner currently holds a lease on this node.
            {
                const p = [_]?[]const u8{ node_id, now_s, owner_run_id };
                var rchk = self.conn.queryParams(
                    "SELECT 1 FROM leases WHERE node_id = $1 AND expires_at > $2::bigint AND ($3::text IS NULL OR run_id <> $3) LIMIT 1",
                    &p,
                ) catch {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rchk.deinit();
                if (rchk.isSerializationRetry()) {
                    self.rollbackQuiet();
                    continue;
                }
                if (rchk.sqlstate != null) {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                }
                if (rchk.rows.len > 0) {
                    self.rollbackQuiet();
                    return error.SubgraphLocked;
                }
            }

            {
                const p = [_]?[]const u8{ live_state_json, private_state_blob, identity_json, status.toString(), now_s, node_id, owner_run_id };
                var rupd = self.conn.queryParams(
                    "UPDATE nodes SET live_state_json = $1, private_state_blob = COALESCE($2, private_state_blob), " ++
                        "identity_json = COALESCE($3, identity_json), status = $4, last_observed_at = $5::bigint " ++
                        "WHERE node_id = $6 AND (status IN ('IN_FLIGHT', 'RECONCILE_NEEDED') " ++
                        "OR ($7::text IS NOT NULL AND EXISTS (SELECT 1 FROM leases WHERE node_id = $6 AND run_id = $7 AND expires_at > $5::bigint)))",
                    &p,
                ) catch {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rupd.deinit();
                if (rupd.isSerializationRetry()) {
                    self.rollbackQuiet();
                    continue;
                }
                if (rupd.sqlstate != null) {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                }
            }
            if (intent_id) |iid| {
                const p = [_]?[]const u8{ now_s, iid };
                var rwal = self.conn.queryParams("UPDATE wal_intents SET completed_at = $1::bigint WHERE intent_id = $2", &p) catch {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rwal.deinit();
                if (rwal.isSerializationRetry()) {
                    self.rollbackQuiet();
                    continue;
                }
                if (rwal.sqlstate != null) {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                }
            } else {
                const p = [_]?[]const u8{ now_s, node_id };
                var rwal = self.conn.queryParams("UPDATE wal_intents SET completed_at = $1::bigint WHERE node_id = $2 AND completed_at IS NULL", &p) catch {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rwal.deinit();
                if (rwal.isSerializationRetry()) {
                    self.rollbackQuiet();
                    continue;
                }
                if (rwal.sqlstate != null) {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                }
            }
            // Clear ONLY expired leases for the reconciled node (never delete an active lease!).
            {
                const p = [_]?[]const u8{ node_id, now_s };
                var rl = self.conn.queryParams("DELETE FROM leases WHERE node_id = $1 AND expires_at <= $2::bigint", &p) catch {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rl.deinit();
                if (rl.isSerializationRetry()) {
                    self.rollbackQuiet();
                    continue;
                }
                if (rl.sqlstate != null) {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                }
            }

            var rcom = self.conn.execSimple("COMMIT") catch {
                self.rollbackQuiet();
                return error.DatabaseError;
            };
            defer rcom.deinit();
            if (rcom.isSerializationRetry()) continue;
            if (rcom.sqlstate != null) return error.DatabaseError;
            return;
        }
        return error.SubgraphLocked;
    }

    fn markNodeStatusImpl(ptr: *anyopaque, node_id: []const u8, status: gs.NodeStatus, now_sec: i64) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const eff_now = self.adjustNow(now_sec);
        var now_b: [32]u8 = undefined;
        const p = [_]?[]const u8{ status.toString(), fmtInt(&now_b, eff_now), node_id };
        var res = self.queryParamsRetry(
            "UPDATE nodes SET status = $1, last_observed_at = $2::bigint " ++
                "WHERE node_id = $3 AND status <> 'IN_FLIGHT' " ++
                "AND NOT EXISTS (SELECT 1 FROM leases WHERE node_id = $3 AND expires_at > $2::bigint)",
            &p,
        ) catch return error.DatabaseError;
        defer res.deinit();
        if (res.sqlstate != null) return error.DatabaseError;
    }

    fn updateObservedStateImpl(
        ptr: *anyopaque,
        node_id: []const u8,
        live_state_json: ?[]const u8,
        private_state_blob: ?[]const u8,
        identity_json: ?[]const u8,
        status: gs.NodeStatus,
        now_sec: i64,
    ) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const eff_now = self.adjustNow(now_sec);
        var now_b: [32]u8 = undefined;
        const p = [_]?[]const u8{ live_state_json, private_state_blob, identity_json, status.toString(), fmtInt(&now_b, eff_now), node_id };
        var res = self.queryParamsRetry(
            "UPDATE nodes SET live_state_json = $1, private_state_blob = COALESCE($2, private_state_blob), " ++
                "identity_json = COALESCE($3, identity_json), status = $4, last_observed_at = $5::bigint " ++
                "WHERE node_id = $6 AND status <> 'IN_FLIGHT' " ++
                "AND NOT EXISTS (SELECT 1 FROM leases WHERE node_id = $6 AND expires_at > $5::bigint)",
            &p,
        ) catch return error.DatabaseError;
        defer res.deinit();
        if (res.sqlstate != null) return error.DatabaseError;
    }

    fn beginIdempotencyKeyImpl(
        ptr: *anyopaque,
        alloc: Allocator,
        key: []const u8,
        fingerprint: []const u8,
        run_id: []const u8,
        now_sec: i64,
        in_progress_ttl_sec: i64,
    ) gs.StoreError!gs.IdempotencyBeginResult {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const eff_now = self.adjustNow(now_sec);
        var now_b: [32]u8 = undefined;
        var exp_b: [32]u8 = undefined;
        const now_s = fmtInt(&now_b, eff_now);
        const exp_s = fmtInt(&exp_b, eff_now + in_progress_ttl_sec);

        var attempt: usize = 0;
        while (attempt < 16) : (attempt += 1) {
            var rbeg = self.execSimpleRetry("BEGIN ISOLATION LEVEL SERIALIZABLE") catch return error.DatabaseError;
            defer rbeg.deinit();
            if (rbeg.sqlstate != null) return error.DatabaseError;

            const sel_p = [_]?[]const u8{key};
            var rsel = self.conn.queryParams(
                "SELECT request_fingerprint, status, response_json, expires_at FROM idempotency_keys WHERE idempotency_key = $1",
                &sel_p,
            ) catch {
                self.rollbackQuiet();
                return error.DatabaseError;
            };
            defer rsel.deinit();
            if (rsel.isSerializationRetry()) {
                self.rollbackQuiet();
                continue;
            }
            if (rsel.sqlstate != null) {
                self.rollbackQuiet();
                return error.DatabaseError;
            }

            if (rsel.rows.len > 0) {
                const row = rsel.rows[0];
                const existing_fp = row[0] orelse "";
                const existing_status = row[1] orelse "";
                const existing_resp = row[2];
                const existing_exp = std.fmt.parseInt(i64, row[3] orelse "0", 10) catch 0;

                if (existing_exp > eff_now) {
                    if (!std.mem.eql(u8, existing_fp, fingerprint)) {
                        self.rollbackQuiet();
                        return error.IdempotencyKeyConflict;
                    }
                    if (std.mem.eql(u8, existing_status, "COMPLETED")) {
                        const duped = try alloc.dupe(u8, existing_resp orelse "{}");
                        errdefer alloc.free(duped);
                        var rc = self.conn.execSimple("COMMIT") catch {
                            self.rollbackQuiet();
                            return error.DatabaseError;
                        };
                        defer rc.deinit();
                        return .{ .replayed = duped };
                    }
                    if (std.mem.eql(u8, existing_status, "IN_PROGRESS")) {
                        self.rollbackQuiet();
                        return error.IdempotencyKeyInProgress;
                    }
                }
                const upd_p = [_]?[]const u8{ fingerprint, run_id, now_s, exp_s, key };
                var rupd = self.conn.queryParams(
                    "UPDATE idempotency_keys SET request_fingerprint = $1, status = 'IN_PROGRESS', recovery_point = 'STARTED', " ++
                        "run_id = $2, response_json = NULL, created_at = $3::bigint, expires_at = $4::bigint WHERE idempotency_key = $5",
                    &upd_p,
                ) catch {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rupd.deinit();
                if (rupd.isSerializationRetry()) {
                    self.rollbackQuiet();
                    continue;
                }
                if (rupd.sqlstate != null) {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                }
            } else {
                const ins_p = [_]?[]const u8{ key, fingerprint, run_id, now_s, exp_s };
                var rins = self.conn.queryParams(
                    "INSERT INTO idempotency_keys (idempotency_key, request_fingerprint, status, recovery_point, run_id, response_json, created_at, expires_at) " ++
                        "VALUES ($1, $2, 'IN_PROGRESS', 'STARTED', $3, NULL, $4::bigint, $5::bigint)",
                    &ins_p,
                ) catch {
                    self.rollbackQuiet();
                    return error.DatabaseError;
                };
                defer rins.deinit();
                if (rins.isSerializationRetry()) {
                    self.rollbackQuiet();
                    continue;
                }
                if (rins.sqlstate) |st| {
                    if (std.mem.eql(u8, &st, "23505")) {
                        self.rollbackQuiet();
                        continue;
                    }
                    self.rollbackQuiet();
                    return error.DatabaseError;
                }
            }

            var rcom = self.conn.execSimple("COMMIT") catch {
                self.rollbackQuiet();
                return error.DatabaseError;
            };
            defer rcom.deinit();
            if (rcom.isSerializationRetry()) continue;
            if (rcom.sqlstate != null) return error.DatabaseError;
            return .{ .acquired = {} };
        }
        return error.DatabaseError;
    }

    fn renewIdempotencyKeyImpl(
        ptr: *anyopaque,
        key: []const u8,
        run_id: []const u8,
        now_sec: i64,
        in_progress_ttl_sec: i64,
    ) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const eff_now = self.adjustNow(now_sec);
        var exp_b: [32]u8 = undefined;
        var now_b: [32]u8 = undefined;
        const p = [_]?[]const u8{ fmtInt(&exp_b, eff_now + in_progress_ttl_sec), key, run_id, fmtInt(&now_b, eff_now) };
        var res = self.queryParamsRetry(
            "UPDATE idempotency_keys SET expires_at = $1::bigint " ++
                "WHERE idempotency_key = $2 AND run_id = $3 AND status = 'IN_PROGRESS' AND expires_at > $4::bigint",
            &p,
        ) catch return error.DatabaseError;
        defer res.deinit();
        if (res.sqlstate != null) return error.DatabaseError;
        if (res.rowsAffected() == 0) return error.LeaseExpiredOrMissing;
    }

    fn completeIdempotencyKeyImpl(
        ptr: *anyopaque,
        key: []const u8,
        run_id: []const u8,
        status: []const u8,
        recovery_point: []const u8,
        response_json: ?[]const u8,
        now_sec: i64,
        retention_ttl_sec: i64,
    ) gs.StoreError!void {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const eff_now = self.adjustNow(now_sec);
        const exp = if (std.mem.eql(u8, status, "FAILED")) eff_now else eff_now + retention_ttl_sec;
        var exp_b: [32]u8 = undefined;
        const p = [_]?[]const u8{ status, recovery_point, response_json, fmtInt(&exp_b, exp), key, run_id };
        var res = self.queryParamsRetry(
            "UPDATE idempotency_keys SET status = $1, recovery_point = $2, response_json = $3, " ++
                "expires_at = $4::bigint WHERE idempotency_key = $5 AND run_id = $6",
            &p,
        ) catch return error.DatabaseError;
        defer res.deinit();
        if (res.sqlstate != null) return error.DatabaseError;
    }

    fn hasActiveLeasesImpl(ptr: *anyopaque, now_sec: i64) gs.StoreError!bool {
        const self: *PostgresStore = @ptrCast(@alignCast(ptr));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        const eff_now = self.adjustNow(now_sec);
        var now_b: [32]u8 = undefined;
        const p = [_]?[]const u8{fmtInt(&now_b, eff_now)};
        var res = self.queryParamsRetry("SELECT 1 FROM leases WHERE expires_at > $1::bigint LIMIT 1", &p) catch return error.DatabaseError;
        defer res.deinit();
        if (res.sqlstate != null) return error.DatabaseError;
        return res.rows.len > 0;
    }
};

test "parsePgUrl parses postgres and postgresql URLs" {
    const p1 = try parsePgUrl("postgres://substate:secret@127.0.0.1:5433/substate_db?sslmode=disable");
    try std.testing.expectEqualStrings("substate", p1.user);
    try std.testing.expectEqualStrings("secret", p1.password);
    try std.testing.expectEqualStrings("127.0.0.1", p1.host);
    try std.testing.expectEqual(@as(u16, 5433), p1.port);
    try std.testing.expectEqualStrings("substate_db", p1.database);

    const p2 = try parsePgUrl("postgresql://localhost/mydb");
    try std.testing.expectEqualStrings("postgres", p2.user);
    try std.testing.expectEqualStrings("", p2.password);
    try std.testing.expectEqualStrings("localhost", p2.host);
    try std.testing.expectEqual(@as(u16, 5432), p2.port);
    try std.testing.expectEqualStrings("mydb", p2.database);

    // Finding 10: refuse silent plaintext downgrade when TLS is required.
    try std.testing.expectError(error.TlsRequiredButUnsupported, parsePgUrl("postgres://u:p@db.internal:5432/app?sslmode=require"));
    try std.testing.expectError(error.TlsRequiredButUnsupported, parsePgUrl("postgres://u:p@db.internal:5432/app?sslmode=verify-ca"));
    try std.testing.expectError(error.TlsRequiredButUnsupported, parsePgUrl("postgres://u:p@db.internal:5432/app?foo=1&sslmode=verify-full"));
}

test "PostgresStore live integration (gated on SUBSTATE_TEST_PG_URL)" {
    const raw_env = std.c.getenv("SUBSTATE_TEST_PG_URL") orelse return;
    const url = std.mem.span(raw_env);
    if (url.len == 0) return;

    const alloc = std.testing.allocator;
    const io = std.testing.io;

    // Open two separate PostgreSQL connections to test real multi-runner concurrency & Zombie Writer!
    const pg_a = try PostgresStore.init(alloc, io, url);
    const store_a = pg_a.graphStore();
    defer store_a.deinit();

    const pg_b = try PostgresStore.init(alloc, io, url);
    const store_b = pg_b.graphStore();
    defer store_b.deinit();

    // Clean any leftover test rows from prior runs.
    var rclean = try pg_a.conn.execSimple("TRUNCATE nodes, edges, wal_intents, leases, idempotency_keys");
    defer rclean.deinit();

    // Upsert a 2-subgraph topology:
    //   team-a/vpc -> team-a/subnet
    //   team-b/vpc -> team-b/subnet
    const seed_nodes = [_]gs.NodeRecord{
        .{ .node_id = "team-a/vpc", .account_id = "111122223333", .region = "eu-north-1", .provider_key = "aws:1", .type_name = "aws_vpc" },
        .{ .node_id = "team-a/subnet", .account_id = "111122223333", .region = "eu-north-1", .provider_key = "aws:1", .type_name = "aws_subnet" },
        .{ .node_id = "team-b/vpc", .account_id = "222233334444", .region = "us-east-1", .provider_key = "aws:2", .type_name = "aws_vpc" },
        .{ .node_id = "team-b/subnet", .account_id = "222233334444", .region = "us-east-1", .provider_key = "aws:2", .type_name = "aws_subnet" },
    };
    try store_a.upsertNodesBatch(&seed_nodes);

    const seed_to = [_][]const u8{ "team-a/subnet", "team-b/subnet" };
    const seed_edges = [_]gs.EdgeRecord{
        .{ .from_node_id = "team-a/vpc", .to_node_id = "team-a/subnet", .edge_kind = "REF_ATTR", .ref_path = "vpc_id" },
        .{ .from_node_id = "team-b/vpc", .to_node_id = "team-b/subnet", .edge_kind = "REF_ATTR", .ref_path = "vpc_id" },
    };
    try store_a.replaceEdgesBatch(&seed_to, &seed_edges);

    // 1. Recursive CTE subgraph discovery from team-a/vpc must include team-a/subnet (2 nodes).
    const sub_a = try store_a.computeSubgraph(alloc, &.{"team-a/vpc"});
    defer {
        for (sub_a) |s| alloc.free(s);
        alloc.free(sub_a);
    }
    try std.testing.expectEqual(@as(usize, 2), sub_a.len);

    // 2. Runner A locks team-a/vpc (locks team-a/vpc + team-a/subnet transitively) at t=1000..1030.
    var lease_a = try store_a.acquireSubgraphLease(alloc, &.{"team-a/vpc"}, "pg-run-a", 1000, 30);
    defer lease_a.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 2), lease_a.locked_node_ids.len);
    try std.testing.expect(try store_a.hasActiveLeases(1005));

    // 3. Runner B acquires disjoint team-b/vpc simultaneously -> MUST SUCCEED with zero lock wait!
    var lease_b = try store_b.acquireSubgraphLease(alloc, &.{"team-b/vpc"}, "pg-run-b", 1000, 30);
    defer lease_b.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 2), lease_b.locked_node_ids.len);
    try std.testing.expect(lease_b.fencing_token > lease_a.fencing_token);

    // 4. Runner B tries to lock colliding downstream team-a/subnet while Runner A's lease is active -> SubgraphLocked!
    try std.testing.expectError(
        error.SubgraphLocked,
        store_b.acquireSubgraphLease(alloc, &.{"team-a/subnet"}, "pg-run-b-collide", 1010, 30),
    );

    // 5. Zombie Writer + Finding 1 Guards against real PostgreSQL:
    //    Runner A starts an apply intent on team-a/vpc -> IN_FLIGHT while lease is active (t=1005).
    try store_a.beginApplyIntent("pg-intent-a", "pg-run-a", "team-a/vpc", lease_a.fencing_token, .UPDATE, "{}", 1005);

    //    Finding 1: Unfenced reconcileNodeState MUST reject with SubgraphLocked while lease_a is active,
    //    and background observer writes MUST NOT overwrite IN_FLIGHT/leased nodes!
    try std.testing.expectError(
        error.SubgraphLocked,
        store_b.reconcileNodeState("team-a/vpc", null, null, "{\"id\":\"clobbered\"}", null, null, .CLEAN, 1010),
    );
    try store_b.updateObservedState("team-a/vpc", "{\"id\":\"observer-clobber\"}", null, null, .DRIFTED, 1010);
    try store_b.markNodeStatus("team-a/vpc", .DRIFTED, 1010);
    {
        var check_inf = (try store_b.getNode(alloc, "team-a/vpc")).?;
        defer check_inf.deinit(alloc);
        try std.testing.expectEqual(gs.NodeStatus.IN_FLIGHT, check_inf.status);
        try std.testing.expect(check_inf.live_state_json == null);
    }

    //    Runner B acquires expired team-a/vpc at t=1035 with a higher monotonic fencing token and commits!
    var lease_b2 = try store_b.acquireSubgraphLease(alloc, &.{"team-a/vpc"}, "pg-run-b2", 1035, 30);
    defer lease_b2.deinit(alloc);
    try std.testing.expect(lease_b2.fencing_token > lease_a.fencing_token);

    try store_b.beginApplyIntent("pg-intent-b2", "pg-run-b2", "team-a/vpc", lease_b2.fencing_token, .UPDATE, "{\"v\":2}", 1036);
    try store_b.commitApplyIntent("pg-intent-b2", "team-a/vpc", lease_b2.fencing_token, "{\"v\":2}", "{\"id\":\"vpc-fresh\"}", "e30=", null, 1, 1037);

    //    Paused Zombie Runner A wakes up and attempts to commit with its stale fencing token -> REJECTED!
    try std.testing.expectError(
        error.FencingTokenMismatch,
        store_a.commitApplyIntent("pg-intent-a", "team-a/vpc", lease_a.fencing_token, "{}", "{\"id\":\"vpc-stale\"}", null, null, 1, 1038),
    );

    //    Verify Runner B's fresh live state remained intact!
    var final_vpc = (try store_b.getNode(alloc, "team-a/vpc")).?;
    defer final_vpc.deinit(alloc);
    try std.testing.expectEqualStrings("{\"id\":\"vpc-fresh\"}", final_vpc.live_state_json.?);
    try std.testing.expectEqual(gs.NodeStatus.CLEAN, final_vpc.status);

    // 6. Finding 3 & 11: Short IN_PROGRESS TTL + renewal + short COMPLETED retention TTL!
    var r_idem1 = try store_a.beginIdempotencyKey(alloc, "pg-idem-short", "fp-1", "run-1", 2000, 30);
    defer r_idem1.deinit(alloc);
    try std.testing.expect(r_idem1 == .acquired);
    try store_a.renewIdempotencyKey("pg-idem-short", "run-1", 2020, 30);
    // Still IN_PROGRESS at t=2045 (renewed to 2050)
    try std.testing.expectError(error.IdempotencyKeyInProgress, store_b.beginIdempotencyKey(alloc, "pg-idem-short", "fp-1", "run-2", 2045, 30));
    // Expires at t=2055 (NOT locked for 24h!) -> run-2 can take over
    var r_idem2 = try store_b.beginIdempotencyKey(alloc, "pg-idem-short", "fp-1", "run-2", 2055, 30);
    defer r_idem2.deinit(alloc);
    try std.testing.expect(r_idem2 == .acquired);
    // Complete with short retention_ttl_sec=60 -> replays at t=2100, expires at t=2120 (NOT 86400s!)
    try store_b.completeIdempotencyKey("pg-idem-short", "run-2", "COMPLETED", "COMPLETED", "{\"ok\":true}", 2056, 60);
    var r_rep = try store_a.beginIdempotencyKey(alloc, "pg-idem-short", "fp-1", "run-3", 2100, 30);
    defer r_rep.deinit(alloc);
    try std.testing.expect(r_rep == .replayed);
    var r_exp = try store_a.beginIdempotencyKey(alloc, "pg-idem-short", "fp-1", "run-4", 2120, 30);
    defer r_exp.deinit(alloc);
    try std.testing.expect(r_exp == .acquired);

    try store_b.releaseLease("pg-run-b");
    try store_b.releaseLease("pg-run-b2");
    try std.testing.expect(!(try store_b.hasActiveLeases(1040)));
}

