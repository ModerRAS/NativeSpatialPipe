# AES67 network audio output

AES67 is a session-scoped output backend. The standalone module owns the PCM ring, PTP follower, media clock, RTP/L16/L24 packetization, sender thread, and network resources. NSP supplies validated playback configuration, connects the rendered audio pool, and handles lifecycle results. Rendering, DSP, and layout selection continue in the existing native pipeline.

## Standards baseline and tiers

| Tier | Item | Status in this branch |
| --- | --- | --- |
| Tier 0 | PTP slave + media clock + absolute RTP timestamps + ts-refclk/mediaclk | Supported (Rust module) |
| Tier 0 | 48 kHz, L16 + L24, 1 ms, 1-8 channels per flow, 1440-byte payload check | Supported |
| Tier 0 | Unique multicast group per flow, shared RTP port 5004, PTP gating | Supported |
| Tier 0 | SDP over ABI (static export) and RFC 2974 SAP with CRC-16 hash/TTL 255/30 s interval/deletion x3 | Supported |
| Tier 0 | DSCP AF41 for media, EF for PTP; media-clock pacing (bounded catch-up) | Supported |
| Tier 0 | Receiver side (IGMP join, jitter buffer, L16/L24 receive, 16ch aggregation) | Not in this branch (receiver lives in TSPI / aoip-aes67) |
| Tier 0 | 16-channel layout delivered as 2 x 8ch | Supported; 16 channels is the current product maximum |
| Tier 1 | 4 ms packet time | Supported; fewer channels per flow because of the 1440-byte budget |
| Tier 1 | HTTP/RTSP SDP service, mDNS advertisement/browse | Not in this branch |
| Tier 2 | 44.1-192 kHz, RTCP, ST 2022-7 | Not implemented: 48 kHz only, RTCP deferred, ST 2022-7 removed |

AES67 mandates 48 kHz and the 1 ms packet profile; 4 ms is the optional capability this sender also offers. The sender is a PTP slave only: it follows an external grandmaster and never runs BMCA.

## Configuration

Select AES67 in the playback configuration panel or set outputBackend to "aes67". Use "fixed" to select the configured sourceStream, or "unified" to use the unified ROAR pipeline. Both sampleRate fields must be 48000: the renderer path feeds 48 kHz PCM and does not resample yet, so the scheduler rejects any other AES67 rate instead of running at the wrong cadence.

    {
      "outputBackend": "aes67",
      "bridgeDll": "C:/path/to/nsp_croksor.dll",
      "outputLayout": "7.1.4",
      "sampleRate": 48000,
      "aes67": {
        "name": "NSP-Studio",
        "sampleRate": 48000,
        "ptimeUs": 1000,
        "codec": "L24",
        "groupBase": "239.69.0.1",
        "payloadType": 96,
        "ssrc": 0,
        "srcInterfaceIp": "192.0.2.1",
        "ptp": {"domain": 0, "lockTimeoutMs": 5000, "timestamping": "auto"},
        "ttl": 32,
        "sourceFilter": true,
        "ringPackets": 64,
        "prebufferFrames": 480,
        "sapAddress": "",
        "sapIntervalMs": 30000
      }
    }

The playback schema and the 12-channel and 16-channel examples under modules/zig-scheduler show the available settings.

The web settings page separates deployment decisions from tuning. The basic panel keeps only
the device name, the source-interface binding and the start multicast group (flow 1 destination
and port). The collapsible advanced panel holds sample rate, packet time (ptime), payload type,
TTL, base SSRC, SAP group/interval, the PTP domain/lock-timeout/timestamping block and a per-flow
editor (destination, port, payload type, SSRC, TTL). Changing ptimeUs re-plans flow widths and
keeps explicit per-flow overrides; the legacy framesPerPacket key is removed on load (the
scheduler still accepts it when it equals the derived sample count). A save that fails validation
opens the advanced section and focuses the first invalid field.

The sample-rate pull-down offers 48 kHz only: the NSP renderer path feeds 48 kHz PCM and does not resample. Packet time offers 1 ms and 4 ms; at 4 ms each L24 flow carries two channels because of the 1440-byte RTP budget.

- name: optional device/session name (printable ASCII, trimmed length at most 63). Omitted or blank
  derives NSP-<COMPUTERNAME> when the session opens. The name appears in the SDP o= username,
  s= and i= lines; spaces survive in s=/i= and fold to '-' in the o= token, and CR/LF or other
  control characters are rejected by the configuration validator.
- sampleRate: 48000 only. The renderer feeds 48 kHz and does not resample, so any other rate is rejected at configure time.
- ptimeUs: 1000 or 4000. Default 1000. At 48 kHz that is 48 or 192 samples per packet; 4 ms is the only optional packet time the sender offers.
- codec: "L16" (2 bytes/sample) or "L24" (3 bytes/sample), both big-endian. Omitted selects L24.
- Every flow carries 1-8 channels (AES67 media profile). The 1440-byte RTP budget can lower that: at 4 ms, L24 fits only two channels per flow, so a 16-channel layout becomes eight flows.
- Provide either groupBase (derived planning) or explicit flows. Multicast flows all use the base port and differ by group (flow k = base + k). Unicast flows keep one destination and walk the port by two (base + 2k), because the odd neighbour is RTCP.
- Ring capacity and prebuffer are fixed in the module (one packet of prebuffer, a 30 ms safety ring); there are no user-tunable latency knobs. Late blocks are dropped and the queue re-anchors instead of accumulating delay.
- SSRC 0 selects a random per-session base; flow k uses base + k unless a row sets its own.
- sapAddress empty selects RFC 2974 global scope 224.2.127.254:9875; sapIntervalMs is 1000-300000, default 30000.

## Migration: FLP01 sender and N150 sinks

The previous FLP01 sender carried 8ch flows on ports 5010/5012. AES67 uses one shared RTP port and unique groups, so migrate as follows:

1. Keep the existing groups (for example 239.69.16.150 and 239.69.16.151).
2. Set both flow ports to 5004. Remove the 5010/5012 entries; validation now rejects them with InvalidAes67Port.
3. Keep the per-flow SSRC pair unique (or leave 0 for the random base + index).
4. Recreate the N150 sinks from the SDP carried by the SAP announcement (the sender no longer writes aes67-sdp.txt).
5. Verify with RTP captures that both flows use 5004 and different group addresses, and that /api/sink/status/N shows receiving with no payload-type errors.



## PTP behavior and network discovery

The sender is a **PTP slave only**. It follows an external grandmaster; it never announces, never runs BMCA and cannot become the master. This matches AES67 (which allows slave-only operation) and avoids the failure modes of a Windows box trying to be a grandmaster. ST 2110-30 conformance, which would require BMCA, is not a goal.

| Setting | Accepted values | Default | Meaning |
| --- | --- | --- | --- |
| aes67.ptp.domain | 0-127 | 0 | PTP domain to follow (AES67 Annex A Table A.1 default 0). |
| aes67.ptp.lockTimeoutMs | 100-120000 ms | 5000 ms | Startup/lock deadline; the session fails if no master locks within it. |
| aes67.ptp.timestamping | auto, software, hardware | auto | No PHC is integrated: software timestamps come from QPC at the socket boundaries, and explicit hardware reports TIMESTAMP_UNAVAILABLE. |

While locked, the follower keeps the current gmIdentity. It only selects a different master after three consecutive announce receipts time out, and it re-locks immediately when the announced gmIdentity changes, so two announcers cannot make it flap.

The SDP emits a=clock-domain:PTPv2 <domain>, a=ts-refclk:ptp=IEEE1588-2008:<GMID>:<domain> and a=mediaclk:direct=0 once locked, and omits the clock reference before the first lock. A changed description raises the SDP version and the old SAP session is withdrawn first (RFC 2974 section 3.2).

### Status reporting

The sender no longer writes a periodic diagnostics file: a 1 Hz write stalled the pacing loop and turned file I/O jitter into packet loss. The ABI exports nsp_aes67_counters, nsp_aes67_ptp_status and nsp_aes67_ring_stats remain, and the scheduler logs three lines at the end of a session (or on failure):

- `AES67 summary` with sent/silent/dropped/late packets, RTP bytes and lock state;
- `AES67 ring` with re-anchors (drop-the-backlog resyncs), the queue depth left and the ring capacity;
- `AES67 blocks` with the producer block count, how many blocks arrived more than 1 ms late, and the minimum/maximum gap between blocks. This is what says whether one packet of prebuffer is enough; `late=0` and a maximum gap near the 10 ms block period mean the cushion has headroom.

The PTP state is a fourth line (`AES67 ptp`) with role, source, domain and reason. Packet captures remain the way to inspect individual announcements.

The module supplies one SDP description per flow (RFC 4566, RFC 7273) while locked and during holdover; SAP announcements carry it.

Software timestamping uses Windows QPC at the socket boundaries; auto uses software when hardware timestamping is unavailable.

The module supplies one SDP description per flow (RFC 4566, RFC 7273) while locked and during holdover, and enables SAP announcements for discovery (RFC 2974). SAP message identifiers are CRC-16 hashes of the SDP, so a changed version is a new session; the previous hash is withdrawn once (RFC 2974 section 3.2, deletions repeated three times) before the new one is announced, and announcements stop only when RTP stops. The NSP web interface retains the configuration panel. Static SDP can be exported through the ABI for HTTP or file delivery; the module does not run an HTTP/RTSP server.

### Device identity and channel metadata in SDP

Every SDP carries the session name in three places:

```
o=NSP-Studio 15008987692570773568 1 IN IP4 192.0.2.1
s=NSP-Studio flow0
m=audio 5004 RTP/AVP 97
i=NSP-Studio flow0 IN/8
a=rtpmap:97 L24/48000/8
a=fmtp:97 channel-order=SMPTE2110.(71)
```

- `o=` username is a single ASCII token: printable characters are kept, spaces, non-ASCII and
  control characters become '-', the token is capped at 64 characters and never empty.
- `i=` repeats the device name plus the flow index and channel count after the media line. It is
  free text (spaces allowed); control characters are dropped so a configured name cannot inject a
  new SDP line. RAVENNA tooling reads the media information line and the origin name, which is why
  both are emitted rather than only the private `a=comment` lines.
- `a=comment:channel-labels`, `a=comment:flow` and `a=comment:channel-offset` remain for diagnosis;
  they are private extensions and are not part of AES67.

`a=fmtp:<payload type> channel-order=SMPTE2110.(<groups>)` is emitted per media section when the
flow's exact label sequence identifies a SMPTE ST 2110-30 grouping symbol:

| Flow labels (exact order) | channel-order |
| --- | --- |
| M or C | SMPTE2110.(M) |
| L,R or FL,FR | SMPTE2110.(ST) |
| L,R,C,LFE,Ls,Rs | SMPTE2110.(51) |
| L,R,C,LFE,Ls,Rs,Lrs,Rrs | SMPTE2110.(71) |
| standard group followed by 1-8 user channels | `<group>,U<nn>` (e.g. 5.1.2 -> 51,U02) |
| 1-8 channels without a standard group | `U<nn>` (e.g. 7.1.4 height flow -> U04) |
| anything else (no standard prefix, or more than eight channels) | omitted |

A wrong channel-order makes a receiver decode the wrong speakers, so the sender omits the attribute
rather than guessing. NSP labels use `Ls/Rs` where ST 2110-30 says `Lss/Rss`; the sequences above
are matched on the project's label names.

## Pacing, QoS and packet format

RTP timestamps are absolute media-clock sample positions (mediaclk:direct=0) and advance by exactly the packet's sample count. The pacing deadline is computed with exact rational arithmetic from the media clock, so odd packet periods and 125 us packets are not batched into 1 ms bursts. Catch-up is bounded in real time by NSP_AES67_CATCH_UP_NS (1 ms per ptime slot is sent per wake; default 2000000 ns, allowed 100000-20000000 ns), so a long OS stall never becomes a ptime x slots burst.

The Windows pacer at 1 ms ptime spins the whole packet period on QPC and sends at the exact grid deadline. At 4 ms it arms the waitable timer and spins only the last eighth of the slot. A relative waitable timer rounds up, so the spin exists to absorb that rounding; the sender never waits for late audio, it sends silence and re-anchors instead.

RTP sockets are marked AF41 (DSCP 34) and PTP sockets EF (DSCP 46) per AES67-2023 sec 6.2. The RTP marker bit is always zero: AES67 assigns it no meaning here and the Merging RAVENNA LKM would read the byte as a wrong payload type. Payloads are L16/L24 big-endian; the 1440-byte RTP payload limit is checked before every send.

## Host lifecycle and lease ownership

The native binding registers the DLL submit function directly with the existing native output pool. On acceptance the DLL copies PCM into its ring and synchronously releases the token once. If submit rejects the block, the pool writer releases it. The module retains neither the PCM pointer nor the lease.

The host waits for module startup to reach PTP lock before publishing session readiness. It polls lifecycle events and surfaces a sender exit as a session failure. Shutdown joins the writer before stopping or closing the backend. The module ABI is documented in modules/aes67/INTERFACE.md.

## Receiver and interop notes

This branch is the sender. The AES67 receiver (IGMP join/leave, jitter buffer, L16/L24 receive, 16-channel aggregation) is implemented outside this worktree. The reference daemon (bondagit aes67-linux-daemon + Merging LKM) accepts 48 kHz L16/L24 1 ms streams; its codec field maps to the same L16/L24 names, and a daemon sink is created from the sender SDP, not by hand. Interop with the N150 daemon must be verified with the T1-T13 matrix (real SDP sink creation, SAP discovery, marker isolation, 44.1/96 kHz, short packet times, multi-flow) before claiming native AES67 operation.
