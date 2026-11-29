const std = @import("std");
const cfg = @import("aes67_config.zig");
const playback = @import("desktop_playback.zig");

fn multicastFile() cfg.File {
    return .{
        .groupBase = "239.69.0.1",
        .srcInterfaceIp = "192.0.2.63",
    };
}

test "defaults are the AES67 baseline: 48 kHz, 1 ms, L24, 5004" {
    const prepared = try cfg.prepare(multicastFile(), 2);
    try std.testing.expectEqual(@as(u32, 48_000), prepared.sample_rate);
    try std.testing.expectEqual(@as(u16, 1_000), prepared.packet_time_us);
    try std.testing.expectEqual(@as(u16, 48), prepared.frames_per_packet);
    try std.testing.expectEqual(cfg.BitDepth.L24, prepared.bit_depth);
    try std.testing.expectEqual(@as(u8, 3), prepared.bytes_per_sample);
    try std.testing.expectEqual(@as(u16, 5004), prepared.port);
    try std.testing.expectEqual(@as(u16, 5004), prepared.flows[0].port);
    try std.testing.expectEqual(@as(u8, 1), prepared.flow_count);
    try std.testing.expectEqual(@as(u8, 96), prepared.payload_type);
    try std.testing.expect(prepared.source_filter);
    try std.testing.expect(prepared.multicast);
    try std.testing.expectEqual(@as(f64, 1.0), prepared.ptimeMilliseconds());
    try std.testing.expectEqual(@as(f64, 1000.0), prepared.packetsPerSecond());
}

test "latency is fixed: one packet of prebuffer and a 30 ms safety ring" {
    var file = multicastFile();
    // Legacy knobs are accepted but ignored.
    file.prebufferFrames = 48_000;
    file.ringPackets = 1_024;
    const one_ms = try cfg.prepare(file, 16);
    try std.testing.expectEqual(@as(u32, 48), one_ms.prebuffer_frames);
    try std.testing.expectEqual(@as(u16, 30), one_ms.ring_packets);
    file.ptimeUs = 4_000;
    const four_ms = try cfg.prepare(file, 2);
    try std.testing.expectEqual(@as(u32, 192), four_ms.prebuffer_frames);
    try std.testing.expectEqual(@as(u16, 30), four_ms.ring_packets);
}

test "16ch at 48k/1ms splits into two 8ch flows on shared port 5004" {
    const prepared = try cfg.prepare(multicastFile(), 16);
    try std.testing.expectEqual(@as(u8, 2), prepared.flow_count);
    try std.testing.expectEqual(@as(u16, 8), prepared.flows[0].channels);
    try std.testing.expectEqual(@as(u16, 8), prepared.flows[1].channels);
    try std.testing.expectEqual(@as(u16, 5004), prepared.flows[0].port);
    try std.testing.expectEqual(@as(u16, 5004), prepared.flows[1].port);
    try std.testing.expectEqual([4]u8{ 239, 69, 0, 1 }, prepared.flows[0].dest_ip);
    try std.testing.expectEqual([4]u8{ 239, 69, 0, 2 }, prepared.flows[1].dest_ip);
}

test "4 ms keeps 16ch L24 as eight 2ch flows inside the 1440 B budget" {
    var file = multicastFile();
    file.ptimeUs = 4_000;
    const prepared = try cfg.prepare(file, 16);
    try std.testing.expectEqual(@as(u16, 192), prepared.frames_per_packet);
    try std.testing.expectEqual(@as(u8, 8), prepared.flow_count);
    for (prepared.flows[0..prepared.flow_count]) |flow| {
        try std.testing.expectEqual(@as(u16, 2), flow.channels);
        try std.testing.expectEqual(@as(usize, 192 * 2 * 3), 1152);
        try std.testing.expect(@as(usize, flow.channels) * 192 * 3 <= cfg.max_payload_bytes);
        try std.testing.expectEqual(@as(u16, 5004), flow.port);
    }
    try std.testing.expectEqual([4]u8{ 239, 69, 0, 8 }, prepared.flows[7].dest_ip);
    // 4 ms L16 fits 3 channels per flow: 6 flows of 3/3/3/3/2/2.
    file.codec = .L16;
    const l16 = try cfg.prepare(file, 16);
    try std.testing.expectEqual(@as(u8, 6), l16.flow_count);
    try std.testing.expectEqual(@as(u16, 3), l16.flows[0].channels);
    try std.testing.expectEqual(@as(u16, 2), l16.flows[5].channels);
}

test "only 48 kHz and 1/4 ms packet times are accepted" {
    for ([_]u32{ 44_100, 88_200, 96_000, 176_400, 192_000, 352_800 }) |rate| {
        var file = multicastFile();
        file.sampleRate = rate;
        try std.testing.expectError(error.InvalidAes67SampleRate, cfg.prepare(file, 16));
    }
    for ([_]u16{ 125, 250, 333, 500, 2_000, 300 }) |ptime| {
        var file = multicastFile();
        file.ptimeUs = ptime;
        try std.testing.expectError(error.InvalidAes67Ptime, cfg.prepare(file, 2));
    }
    var file = multicastFile();
    file.ptimeUs = 4_000;
    const prepared = try cfg.prepare(file, 2);
    try std.testing.expectEqual(@as(f64, 4.0), prepared.ptimeMilliseconds());
    try std.testing.expectEqual(@as(f64, 250.0), prepared.packetsPerSecond());
}

test "multicast requires an egress interface and unique groups" {
    var file = cfg.File{ .groupBase = "239.1.0.1" };
    try std.testing.expectError(error.Aes67MulticastRequiresSourceInterface, cfg.prepare(file, 8));
    file.srcInterfaceIp = "192.0.2.63";
    _ = try cfg.prepare(file, 8);
    // 224.0.0.0/24 is the link-local control block, never a media group.
    file.groupBase = "224.0.0.1";
    try std.testing.expectError(error.InvalidAes67Destination, cfg.prepare(file, 8));
    file.groupBase = "239.1.0.1";
}

test "unicast needs no source interface and derives base + k ports" {
    const file = cfg.File{ .groupBase = "192.0.2.20" };
    const prepared = try cfg.prepare(file, 16);
    try std.testing.expectEqual(@as(u8, 2), prepared.flow_count);
    try std.testing.expectEqual(@as(u16, 5004), prepared.flows[0].port);
    try std.testing.expectEqual(@as(u16, 5006), prepared.flows[1].port);
    try std.testing.expect(!prepared.multicast);
    try std.testing.expectEqual(@as(?[4]u8, null), prepared.flows[0].source_ip);
}

test "explicit flows keep even per-flow ports and reject odd ones" {
    var file = multicastFile();
    var rows = [_]cfg.Flow{
        .{ .destIp = "239.1.0.10", .channels = 8, .channelOffset = 0 },
        .{ .destIp = "239.1.0.11", .port = 5006, .channels = 8, .channelOffset = 8 },
    };
    file.flows = &rows;
    const prepared = try cfg.prepare(file, 16);
    try std.testing.expectEqual(@as(u16, 5004), prepared.flows[0].port);
    try std.testing.expectEqual(@as(u16, 5006), prepared.flows[1].port);
    rows[1].port = 5005;
    try std.testing.expectError(error.InvalidAes67Port, cfg.prepare(file, 16));
}

test "explicit 10ch L24 at 1 ms exceeds the eight-channel profile" {
    var file = multicastFile();
    file.flows = &.{.{ .destIp = "239.1.0.1", .channels = 10, .channelOffset = 0 }};
    try std.testing.expectError(error.InvalidAes67FlowChannels, cfg.prepare(file, 10));
}

test "legacy mirror format is rejected" {
    var file = cfg.File{
        .destIp = "239.1.0.1",
        .port = 5010,
        .flows = &.{.{ .destIp = "239.1.0.1", .channels = 8, .channelOffset = 0 }},
        .srcInterfaceIp = "192.0.2.63",
    };
    try std.testing.expectError(error.Aes67LegacyMirrorFormat, cfg.prepare(file, 8));
    file.destIp = null;
    file.port = null;
    _ = try cfg.prepare(file, 8);
}

test "removed AES67 switches still parse and stay inert" {
    const json =
        \\{"groupBase":"239.69.0.1","srcInterfaceIp":"192.0.2.63","ringPackets":512,"prebufferFrames":480,"portPolicy":"strict","flowMode":"standard","redundant":false,"ptp":{"domain":0,"lockTimeoutMs":15000,"timestamping":"auto","mode":"slave","priority1":128,"priority2":128,"announceTimeoutMs":6000,"gmCapable":false}}
    ;
    var parsed = try std.json.parseFromSlice(cfg.File, std.testing.allocator, json, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("strict", parsed.value.portPolicy.?);
    try std.testing.expectEqualStrings("slave", parsed.value.ptp.?.mode.?);
    const prepared = try cfg.prepare(parsed.value, 2);
    try std.testing.expectEqual(@as(u32, 48), prepared.prebuffer_frames);
    try std.testing.expectEqual(@as(u16, 30), prepared.ring_packets);
    try std.testing.expectEqual(@as(u16, 1_000), prepared.packet_time_us);
}

test "SAP address defaults to 224.2.127.254 and is configurable" {
    const defaults = try cfg.prepare(multicastFile(), 2);
    try std.testing.expectEqual([4]u8{ 224, 2, 127, 254 }, defaults.sap_address);
    try std.testing.expectEqual(@as(u32, 30_000), defaults.sap_interval_ms);
    var file = multicastFile();
    file.sapAddress = "239.255.255.255";
    const configured = try cfg.prepare(file, 2);
    try std.testing.expectEqual([4]u8{ 239, 255, 255, 255 }, configured.sap_address);
    file.sapAddress = "192.0.2.1";
    try std.testing.expectError(error.InvalidAes67SapAddress, cfg.prepare(file, 2));
    file.sapAddress = "224.0.0.1";
    try std.testing.expectError(error.InvalidAes67SapAddress, cfg.prepare(file, 2));
    file.sapAddress = "";
    file.sapIntervalMs = 500;
    try std.testing.expectError(error.InvalidAes67SapInterval, cfg.prepare(file, 2));
}

test "codec selection and frames-per-packet cross checks" {
    var file = multicastFile();
    file.codec = .L16;
    var prepared = try cfg.prepare(file, 8);
    try std.testing.expectEqual(cfg.BitDepth.L16, prepared.bit_depth);
    file.framesPerPacket = 48;
    prepared = try cfg.prepare(file, 8);
    try std.testing.expectEqual(@as(u16, 48), prepared.frames_per_packet);
    file.framesPerPacket = 44;
    try std.testing.expectError(error.UnsupportedAes67PacketFrames, cfg.prepare(file, 8));
}

test "channel map must be a permutation" {
    var file = multicastFile();
    const map = [_]u16{ 6, 7, 2, 3, 8, 9, 4, 5, 0, 1, 10, 11, 14, 15, 12, 13 };
    file.channelMap = &map;
    const prepared = try cfg.prepare(file, 16);
    try std.testing.expectEqual(@as(u16, 6), prepared.channel_map[0]);
    try std.testing.expectEqual(@as(u16, 0), prepared.channel_map[8]);
    var bad = map;
    bad[1] = 6;
    file.channelMap = &bad;
    try std.testing.expectError(error.InvalidAes67ChannelMap, cfg.prepare(file, 16));
}

test "allocation helpers stay inside class D" {
    const base = [4]u8{ 239, 1, 0, 1 };
    try std.testing.expectEqual([4]u8{ 239, 1, 0, 1 }, cfg.allocateFlowGroup(base, 0).?);
    try std.testing.expectEqual([4]u8{ 239, 1, 0, 2 }, cfg.allocateFlowGroup(base, 1).?);
    try std.testing.expect(cfg.allocateFlowGroup([4]u8{ 239, 255, 255, 255 }, 1) == null);
    try std.testing.expectEqual([4]u8{ 239, 1, 0, 1 }, cfg.parseIpv4Address("239.1.0.1").?);
    try std.testing.expect(cfg.parseIpv4Address("239.1.0") == null);
}

test "playback JSON accepts the surviving transport fields" {
    const allocator = std.testing.allocator;
    const text =
        "{\"bridgeDll\":\"C:/fixture/bridge.dll\",\"outputBackend\":\"aes67\",\"outputLayout\":\"9.1.6\"," ++
        "\"sampleRate\":48000,\"aes67\":{\"sampleRate\":48000,\"ptimeUs\":4000,\"codec\":\"L24\"," ++
        "\"basePort\":5004,\"groupBase\":\"239.69.0.1\"," ++
        "\"sapAddress\":\"224.2.127.254\",\"sapIntervalMs\":30000,\"srcInterfaceIp\":\"192.0.2.63\"}}";
    var parsed = try playback.parse(allocator, text);
    defer parsed.deinit();
    try parsed.value.validate();
    const prepared = try cfg.prepare(parsed.value.aes67.?, 16);
    try std.testing.expectEqual(@as(u16, 4_000), prepared.packet_time_us);
    try std.testing.expectEqual(@as(u8, 8), prepared.flow_count);
}
