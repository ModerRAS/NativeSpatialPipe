# AES67 module C ABI

The session-scoped Windows DLL is nsp_aes67.dll. The DLL owns PTP, RTP, optional SAP, clocks, the PCM ring and its worker. The host supplies validated playback settings, submits PCM and handles lifecycle events. See [nsp_aes67.h](nsp_aes67.h).

## Configuration

Create with nsp_aes67_create(&session) and configure before starting. Set struct_size to sizeof(NspAes67Config) (168 bytes). The first 128 bytes are compatible with the original 1 ms / 48 kHz ABI; a 152-byte struct_size is accepted with the PTP topology defaults (mode slave) and a 128-byte struct_size is accepted with all appended defaults (48 kHz, L24, 1 ms, port 5004, SAP group 224.2.127.254, PTP slave). The module copies configuration, flows and labels during configure.

- **Sampling rate**: 44100, 48000, 88200, 96000, 176400 and 192000 Hz. 48 kHz is the AES67-mandatory rate; 44.1 and 96 kHz are recommended; 88.2/176.4/192 kHz are RAVENNA-family extensions. Zero selects 48000. The module accepts all of them; the NSP scheduler currently prepares only 48 kHz because its renderer path does not resample yet.
- **Packet time**: 125, 250, 333, 500, 1000, 2000 or 4000 microseconds; zero selects 1000. Sample counts follow AES67-2023 Table 2 and are derived from the rate family: the "1 millisecond" profile is 48 samples at both 48 kHz and 44.1 kHz (96 at 96 kHz, 192 at 192 kHz), so a 44.1 kHz 1 ms packet lasts 1.088 ms, is advertised as a=ptime:1.09 and paced at 918.75 packets/s. RTP timestamps advance by exactly samples-per-packet (48) on every packet; the pacing grid is exact rational media-clock time and never drifts.
- **Encoding**: bit_depth 0 = L24 (3 bytes/sample), 1 = L16 (2 bytes/sample), both big-endian two's complement (RFC 3551 4.5.11 / RFC 3190 clause 4). Omitted selects L24; the host defaults to L16 for the 44.1 kHz family because AES67 requires L16 support there.
- **Payload budget**: every RTP datagram is checked against the 1440-byte AES67 payload maximum (AES67-2023 sec 6.3).
- **Flow modes** (flow_mode): 0 standard (default) keeps the AES67 media profile of at most 8 channels per flow, so 16ch = 2 x 8ch and 64ch = 8 x 8ch; the 1440-byte budget is still checked for every flow (a standard split that needs more than 8 flows or overflows a flow is rejected). 1 extension packs each flow to the 1440-byte limit first: max_ch = floor(1440 / (samples x bytes)) and flow_count = ceil(total / max_ch), so a single 16ch flow is used when it fits (48k/250us/16ch L24 = 576 B, 48k/125us/16ch L24 = 288 B, 192k/125us/16ch L24 = 1152 B) and only oversized payloads split (48k/1ms/16ch L24 = 2304 B -> 2 x 8ch). Extension flows wider than 8 channels are a product EXTENSION, not AES67 media-profile conformance; use standard for third-party interop. With flow_count=0 the plan and destinations are derived (default_dest_ip + flow index, one unique class-D group per flow); explicit rows are used verbatim when supplied.
- **Ports**: the standard RTP port is 5004 for every flow; flows are distinguished by unique multicast groups. Redundant ST 2022-7 legs use port 5006 (primary + 2) and produce a second media section under a=group:DUP. port_policy 0 (strict, default) rejects any divergent per-flow port; port_policy 1 accepts even per-flow ports for migration/lab use. Media ports must be even. Legacy FLP01 sender ports 5010/5012 must migrate to 5004 with unique groups.
- Channels must be 1-256 in total. Optional channel_labels points to an array of channels NUL-terminated UTF-8 strings. NULL selects numbered labels. A NULL session_name selects "NativeSpatial Pipe AES67". Flow spans are zero-based and must cover the whole channel layout once. Each destination endpoint and effective SSRC must be unique; two multicast flows may never share a group (AES67 6.1.3).
- SSRC: a zero ssrc_base selects a random per-session base (RFC 3550 5.1); flow k uses base + k unless the row sets its own SSRC. RTP sequence numbers start at 0 per flow and are continuous except for signalled pacing gaps.
- Ring capacity is 8-1024 ms and prebuffer is at most 1000 ms or the ring capacity. Zero selects 100 ms and 10 ms. Audio is interleaved float32. A non-null channel_map is an array of channels zero-based source indices and may repeat indices. Set input_channels to the interleaved source width, or zero when it equals channels.
- Explicit flows may set payload_type to 96-127 or zero for the default. The default payload type is 96. The source_filter flag emits an RFC 4570 filter for multicast using the actual egress address; default_source_filter applies to generated flows (the scheduler default is on, matching the reference daemon).
- Timestamp mode values 0/1/2 select auto/software/hardware. Software samples the Windows monotonic QPC timebase at UDP boundaries. Hardware currently returns TIMESTAMP_UNAVAILABLE. Auto selects software when no hardware source is available.
- PTP domain is 0-127. An optional eight-octet GM identity is pinned when nonzero. An all-zero multicast address selects 224.0.1.129 and zero event/general ports select 319/320. A nonzero master IP selects unicast test mode. In this mode local event/general ports may request ephemeral bindings (zero) or explicit loopback test ports.
- **PTP**: slave only. The 168-byte revision's former topology bytes are reserved and must be zero; a non-zero byte (an old gm/auto/local caller) rejects the configuration. The follower's announce deadline is max(6 s, five times the qualified GM's advertised interval, clamped to 125 ms-8 s).
- A zero lock timeout selects 8000 ms. The legacy loss_timeout_ms ABI field remains accepted for compatibility.
- **SAP**: sap=1 enables RFC 2974 announcements. The group defaults to 224.2.127.254:9875 (global scope) and is configurable (for example 239.255.255.255 on the N150 deployment). sap_interval_ms defaults to 30000 and accepts 1000-300000; each repeat adds the RFC 2974 random offset. The message-id hash is a CRC-16 of the announced SDP, so any description change yields a new identity. SAP is sent with IP TTL 255 and deletions are repeated three times. Announcements continue during PTP holdover while RTP still flows, and are withdrawn only when RTP actually pauses or the session stops. Static SDP is available at any time through nsp_aes67_sdp while the session is locked or in holdover.
- **QoS**: RTP sockets are marked AF41 (DSCP 34) and PTP sockets EF (DSCP 46) per AES67-2023 sec 6.2 Table 1. Marking is best effort through IP_TOS.

## Lifecycle and diagnostics

Serialize management calls on each handle. Submit may run concurrently with start, stop and event polling. Quiesce and unbind all callbacks before closing the handle. Successful close destroys it. If close times out, the handle remains valid for a retry. All functions return zero on success except event polling and SDP retrieval.

| Interface result | Meaning |
| --- | --- |
| start returns 0 | Worker reached PTP lock. A STARTED event is available. |
| start returns negative | Startup failed. Codes distinguish invalid state, socket I/O, unavailable timestamp backend, gm mode without a readable identity (-10) and lock timeout. |
| poll returns 1 | A lifecycle event was copied to the output. |
| poll returns 0 | No pending event. |
| PTP_LOST | PTP lock was lost and holdover started. RTP and SAP continue on the previous fit; if the deadline expires RTP pauses and the SDP announcement is withdrawn. The event is not proof that RTP already stopped. |
| SENDER_EXITED | An active worker stopped unexpectedly. Inspect its code and detail. |
| stop returns 0 | On a running or finished worker, stop joined it, released its resources, and queued STOP_COMPLETE. |
| stop/close returns JOIN_TIMEOUT | Worker has not joined. Keep the handle alive and retry. |

Counters are diagnostic and scoped to the current or last start. Dropped and late count frames and the other counters count RTP flow datagrams or their bytes. Counters include actual timestamp mode, fit offset, rate and RMS. In local mode RTP flows but counters.locked stays 0, so the host never reports a PTP lock for a local reference. The appended EXTENSION export nsp_aes67_ptp_status returns an NspAes67PtpStatus with mode, role, source, domain, time_traceable, ptp_timescale, gm_identity, a stable reason tag and the role-transition count; the same snapshot is written to the optional nsp_aes67 ptp diagnostics log line (NSP_AES67_PTP_DIAGNOSTICS=1). The Windows scheduler calls nsp_aes67_counters and nsp_aes67_ptp_status once a second and writes <output-dir>/aes67-diagnostics.json with those snapshots. Retrieve one SDP document per zero-based flow with nsp_aes67_sdp while a media clock exists (locked, GM active, local or holdover). A NULL buffer with capacity 0 queries required bytes including the terminating NUL.

Known limitation: the submit path serializes producer blocks on an audio mutex (the ring is not a lock-free SPSC queue). The critical section is one bounded copy and is released before release_fn runs, and the measured contention rate under 125 us ptime is NOT_RUN; a lock-free ring is future work. The Windows scheduler writes counters and PTP status once a second to aes67-diagnostics.json, so contention-related slot drops are at least observable.

## Native pool callback

Register nsp_aes67_submit_leased directly as the pool-output callback and pass the handle as its context. Its parameter order and C calling convention match Zig publishPool. The source buffer must contain frames * channels floats and remain readable during the call. A return of 0 transfers ownership and the module calls release_fn(token) exactly once, synchronously after copying into its ring or accounting for the dropped or late frames. A negative return leaves ownership with the producer. The module retains neither the PCM pointer nor the lease token. Use monotonic host frame indices within one start.

## Clocking and network discovery

RTP timestamps are the absolute PTP-epoch media-clock sample position modulo 2^32 (mediaclk:direct=0). For 48 kHz / 1 ms packet k carries timestamp samples_per_packet * k. For 44.1 kHz the same 48-sample step applies while the exact rational deadline is 48/44100 s per packet. A late wake sends the oldest retained slots first, with one packet and one PCM slice per flow per slot. NSP_AES67_CATCH_UP_NS caps the older audio sent per wake: the budget (default 2 ms, allowed 0.1-20 ms) is divided by the ptime slot period and clamped to 1-64 slots, so the burst stays constant in real time at every ptime. If more slots are due, the oldest excess is discarded and RTP sequence/timestamp jump by the same number of slots. Before prebuffer completes and during underrun, each missing slice is zero padded.

The RTP marker bit is always zero. AES67 assigns it no meaning for these payloads (RFC 3550 5.3), and the Merging RAVENNA LKM compares RTP byte 1 literally against the payload type, so an M=1 packet would be dropped as a payload-type error.

The Windows worker requests MMCSS Pro Audio priority. Up to 1 ms ptime it spins the whole packet period on QPC and never arms the waitable timer: a relative waitable timer is rounded up by the ~0.5 ms system tick, which is larger than the slot at these ptimes and made the sender wake one slot late, send a catch-up pair, and force receivers to buffer at least 4 ms. At 333 us and 1 ms the timer stays parked for the whole session; that costs roughly one core at 1 ms ptime. Longer packet times keep the coarser path: a high-resolution waitable timer followed by a QPC spin whose budget is one eighth of the packet period (capped at 0.5 ms). The worker releases timer and MMCSS resources when it exits.

Timestamping honesty: this Windows sender does not integrate a PHC. Software/auto use Windows QPC at the socket boundaries; explicit hardware reports TIMESTAMP_UNAVAILABLE at start. Intel I225/I226 supports IEEE 1588 only with its Linux drivers (vendor statement), so a Windows hardware-timestamp path would need a different NIC or a vendor stack. GM mode therefore announces a software-grade clock (currentUtcOffset can be configured, but the GM time base is a monotonic anchor at activation or the Windows system UTC at activation) and hardware timestamping for both the follower and the GM remains NOT_RUN.

The follower uses two-step PTPv2 end-to-end Delay_Req exchanges over IPv4. It follows the master the runtime selects: three consecutive Announce messages are required before a master is followed, so two announcers cannot make the stream flap; the current master stays pinned until it times out or a different grandmaster proves itself with three Announces of its own. It accepts both ptpTimescale=1 and ptpTimescale=0 (ARB) Announce messages and preserves the PTP epoch; ARB acceptance is a documented DEVIATION from AES67 sec 5 (frequency lock only, time_traceable=false, arbitrary epoch). time_traceable is derived from the TIME_TRACEABLE flag (0x0010) or a traceable clockClass, never from ptpTimescale. The monotonic Announce deadline is max(6 s, five times the qualified GM's advertised interval). A clock fit also needs an accepted update within five Announce intervals. The fit gates are eight exchanges spanning at least 750 ms and a rate up to +/-500 ppm. Phase residual RMS is limited to 2 ms with software timestamps or 250 us with hardware. Explicit lock_timeout_ms values must be 100-120000 ms.

The sender never announces and has no grandmaster engine or BMCA: AES67 allows slave-only operation, and ST 2110-30 conformance (which would require BMCA) is not a goal. Multicast TTL 16 and DSCP EF match the validated board profile; TTL is a deployment choice (RFC 1112 sec 6.1 only defaults unspecified multicast TTL to 1; RFC 5771 sec 5 places 224.0.1.129 in the Internetwork Control Block).

NSP_AES67_HOLDOVER_MS accepts 1000-3000 ms and defaults to 2000 ms. During holdover the sender keeps using the last accepted fit, retains the PCM queue, keeps SAP/SDP announced, and withdraws the announcement only when RTP pauses at the holdover deadline. On recovery it re-anchors on the new fit and raises the SDP version; because the CRC-16 hash changes, the previous session is withdrawn through SAP once (RFC 2974 section 3.2) and the new one is announced.

Set NSP_AES67_PTP_DIAGNOSTICS=1 to write opt-in stderr snapshots once a second and on lock, holdover and pause transitions. The pacing line reports rate, ptime, samples_per_packet, packetsSent, framesSent, due/caught-up/dropped slots, wake lateness, silent packets and PCM consumption.

One SDP document is available per active flow; the serialized order is v=, o=, s=, c=, t=, then m= with a=rtpmap (L16 or L24), a=sendonly, a=ptime (milliseconds), a=source-filter, a=sync-time:0, a=framecount, then, once locked, a=clock-domain:PTPv2 <domain>, a=ts-refclk:ptp=IEEE1588-2008:<uppercase GMID>:<domain> and a=mediaclk:direct=0; before the first lock no clock reference is emitted at all. a=sync-time and a=framecount are RAVENNA conventions; a=clock-domain is an ST 2110 convention; AES67 itself requires ptime, ts-refclk and mediaclk. A role change raises the SDP version and changes the CRC-16 hash, so the previous SAP session is withdrawn and the new one announced instead of leaving a stale sink until the implicit timeout. No SDP exists before the first media clock (no lock yet); during holdover the last valid SDP remains available.

## Windows build and artifact path

Build.ps1 uses Rust 1.97.1 x86_64-pc-windows-gnullvm and LLVM-MinGW. The default target is build/nsp-product/runtime. The DLL is at release/nsp_aes67.dll beneath that target. With repo-relative tooling, the script defaults to work/rust/cargo, work/rust/rustup and work/rust-bootstrap/llvm-fast/llvm-mingw-20261006-ucrt-x86_64/bin.

The pinned Windows cross toolchain is installed by tools/ci/Prepare-Windows.ps1 under the checkout's
work/ directory (never a machine-specific path). The same layout is used for a local run:

~~~powershell
# Run from the repository root after tools/ci/Prepare-Windows.ps1 has provisioned work/.
$llvm = "$PWD/work/rust-bootstrap/llvm-fast/llvm-mingw-20261006-ucrt-x86_64/bin"
$env:CARGO_HOME = "$PWD/work/rust/cargo"
$env:RUSTUP_HOME = "$PWD/work/rust/rustup"
$env:PATH = "$env:CARGO_HOME/bin;$llvm;$env:PATH"
$env:CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER = 'x86_64-w64-mingw32-clang'
$env:TEMP = $PWD.Path
$env:TMP = $env:TEMP
$env:TMPDIR = $env:TEMP
cargo +1.97.1-x86_64-pc-windows-gnullvm test --offline --locked --manifest-path modules/aes67/Cargo.toml
powershell.exe -NoProfile -ExecutionPolicy Bypass -File modules/aes67/Build.ps1 -TargetDirectory modules/aes67/target/product -LlvmBin $llvm
~~~

The optional NSP_AES67_TEST_LOCK_TIMEOUT_MS environment variable sets the loopback fixture's acquire and reacquire deadlines. NSP_AES67_TEST_DLL selects the product DLL for the Windows DLL-loading smoke test. Without a DLL path, the remaining Rust tests run directly against the ABI implementation.