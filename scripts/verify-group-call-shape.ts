/**
 * Offline group-call wire-shape verification.
 *
 * Generates the packet sequence PlanetTransport would send under the
 * documented example conditions (ANDROID device info,
 * mediaKeyMode "audio-secret-sender", payload prefix 00,
 * packetizeNativeGroupOpusPairs, timestampStep 1920, 40 ms pacing)
 * against a synthetic relay, then compares it with the native-app
 * shape observed in the 2026-12-28 capture comparison.
 *
 * No network, account, route, or captured packet is used. The relay
 * answer and all identifiers below are synthetic.
 *
 * Usage: node --experimental-strip-types scripts/verify-group-call-shape.ts [--strict] [--seconds N] [--ablation]
 * (or run it with tsx). --strict exits non-zero when a checked shape
 * still differs from the native observation. --ablation additionally
 * runs each of the four native-shape fixes switched off in turn and
 * lists how the shape changes, since the decisive fix is not yet
 * isolated. PT127 FEC now has a companion stream, but its payload
 * format is guessed (the native format is undetermined), so that
 * check verifies presence/shape only and says so.
 */
import {
	aesCtrDecrypt,
	aesCtrEncrypt,
	buildDirectionLabel,
	buildPlanetCtrIv,
	deriveCallKeys,
	derivePlanetMediaStreamKeying,
	generateEphemeralKeypair,
	hmacTag,
	tagEquals,
	type TransportKeys,
} from "../packages/linejs/client/features/call/planet/crypto.ts";
import { makeChunkHdr } from "../packages/linejs/client/features/call/planet/framing.ts";
import {
	CC_MSG,
	decodeFields,
	decodePlanetMsg,
	encodeVarint,
	MC_MSG,
	packPlanetCcMsg,
	packPlanetMsg,
	wrapCcMsg,
} from "../packages/linejs/client/features/call/planet/schema.ts";
import {
	type GroupNativeShapeFixes,
	PlanetTransport,
} from "../packages/linejs/client/features/call/planet/transport.ts";
import { decodeGuessedPt127FecPayload } from "../packages/linejs/client/features/call/planet/fec.ts";
import { packetizeNativeGroupOpusPairs } from "../packages/linejs/client/features/call/audio.ts";
import { opusCodecFactory } from "../packages/linejs/client/features/call/opus.ts";
import {
	deriveSrtpContext,
	parseRtp,
	srtpDecrypt,
} from "../packages/linejs/client/features/call/srtp.ts";

const strict = process.argv.includes("--strict");
const ablation = process.argv.includes("--ablation");
const secondsArg = process.argv.indexOf("--seconds");
const SECONDS = secondsArg >= 0 ? Number(process.argv[secondsArg + 1]) : 6;
const DISPLAY_NAME = "Verify Bot";

function concatBytes(parts: Uint8Array[]): Uint8Array {
	const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
	let off = 0;
	for (const p of parts) {
		out.set(p, off);
		off += p.length;
	}
	return out;
}

function field(tag: number, value: number | Uint8Array): Uint8Array {
	return value instanceof Uint8Array
		? concatBytes([encodeVarint((tag << 3) | 2), encodeVarint(value.length), value])
		: concatBytes([encodeVarint(tag << 3), encodeVarint(value)]);
}

// Synthetic participate answer: field 11 = receive SSRC, field 61 =
// transmit SSRC (the orientation the docs and native analysis agree
// on). Audio PT is 120, as on the native wire.
function groupAnswer(): Uint8Array {
	const streams: Array<[string, number, number, number]> = [
		["A", 120, 1001, 2001],
		["V", 121, 1002, 2002],
		["D", 101, 1003, 2003],
	];
	return concatBytes([
		...streams.map(([name, pt, rx, tx]) =>
			field(
				1,
				concatBytes([
					field(1, concatBytes([field(1, new TextEncoder().encode(name)), field(3, 1)])),
					field(2, concatBytes([field(1, pt), field(11, rx), field(61, tx)])),
				]),
			),
		),
		field(2, field(2, field(1, new Uint8Array(30).fill(7)))),
	]);
}

function buildServerWire(
	keys: TransportKeys,
	plaintext: Uint8Array,
	sequence: number,
	bootstrap: { label: number; seed: Uint8Array; pub: Uint8Array },
): Uint8Array {
	const ct = aesCtrEncrypt(keys.encKey, buildPlanetCtrIv(keys.ctrBase, sequence), plaintext);
	const prefix = concatBytes([buildDirectionLabel(bootstrap.label), bootstrap.seed, bootstrap.pub]);
	const sec = new Uint8Array([
		0,
		0,
		0,
		0x28 | ((plaintext.length >>> 8) & 0x07),
		plaintext.length & 0xff,
	]);
	const totalLen = 6 + prefix.length + sec.length + ct.length + 16;
	const chunkLogical = ((((totalLen - 4) << 5) | 0x1d) & 0xffff) >>> 0;
	const chunk = makeChunkHdr(chunkLogical);
	const hdr = new Uint8Array([
		chunk & 0xff,
		(chunk >>> 8) & 0xff,
		(sequence >>> 8) & 0xff,
		sequence & 0xff,
		0x06,
		0x02,
	]);
	const macInput = concatBytes([hdr, prefix, sec, ct]);
	return concatBytes([macInput, hmacTag(keys.macKey, macInput)]);
}

function decryptRegularWire(keys: TransportKeys, wire: Uint8Array): Uint8Array | undefined {
	const tag = wire.subarray(wire.length - 16);
	const macInput = wire.subarray(0, wire.length - 16);
	if (!tagEquals(tag, hmacTag(keys.macKey, macInput))) return undefined;
	const seq = ((wire[2] << 8) | wire[3]) & 0xffff;
	return aesCtrDecrypt(
		keys.encKey,
		buildPlanetCtrIv(keys.ctrBase, seq),
		wire.subarray(6, wire.length - 16),
	);
}

interface Captured {
	atMs: number;
	kind: string;
	bytes: number;
	wire: Uint8Array;
	plain?: Uint8Array;
}

interface Check {
	name: string;
	native: string;
	observed: string;
	pass: boolean;
}

async function runScenario(
	seconds: number,
	fixesOff: Partial<GroupNativeShapeFixes> = {},
): Promise<Check[]> {
	const peer = generateEphemeralKeypair();
	const captured: Captured[] = [];
	const debugEvents: Array<Record<string, unknown>> = [];
	const started = Date.now();
	let receiveKeys: TransportKeys | undefined;
	const transport = new PlanetTransport({
		localMid: "u-local",
		timeoutMs: 5000,
		mediaKeyMode: "audio-secret-sender",
		deviceInfo: "ANDROID\t26.6.2\tAndroid OS\t16",
		displayName: DISPLAY_NAME,
		groupNativeShapeFixes: fixesOff,
		debug(event) {
			debugEvents.push(event);
		},
		wireSend(wire, endpoint) {
			const atMs = Date.now() - started;
			if (endpoint.bootstrap) {
				captured.push({
					atMs,
					kind: "participate",
					bytes: wire.length,
					wire,
					plain: endpoint.plaintext,
				});
				const request = decodePlanetMsg(endpoint.plaintext);
				const clientPub = wire.subarray(6 + 2 + 16, 6 + 2 + 16 + 33);
				const label = ((wire[6] << 8) | wire[7]) & 0xffff;
				const seed = new Uint8Array(wire.subarray(8, 24));
				receiveKeys = deriveCallKeys({
					mpkey: clientPub,
					local: peer,
					bootstrapSeed: seed,
					sendLabel: label,
					recvLabel: label,
				}).recv;
				const replySeed = new Uint8Array(16).fill(3);
				const sendKeys = deriveCallKeys({
					mpkey: clientPub,
					local: peer,
					bootstrapSeed: replySeed,
					sendLabel: 2,
					recvLabel: 2,
				}).send;
				const body = concatBytes([field(1, 0), field(6, groupAnswer()), field(7, 88)]);
				const plain = packPlanetMsg(
					{
						userId: "u-server",
						msgId: 1,
						sessId: new Uint8Array(16).fill(4),
						tranId: new Uint8Array(16).fill(1),
						tranSeq: 1,
						locNonce: 9n,
						rmtNonce: 0n,
					},
					{
						kind: "cc",
						data: packPlanetCcMsg(
							{ cid: request.cc!.hdr!.cid!, srcChanId: 77n, dstChanId: 0n },
							wrapCcMsg(CC_MSG.PARTICIPATE_RSP, body),
						),
					},
				);
				return buildServerWire(sendKeys, plain, 1, {
					label: 2,
					seed: replySeed,
					pub: peer.publicKey,
				});
			}
			if (wire.length >= 12 && (wire[0] & 0xc0) === 0x80) {
				captured.push({ atMs, kind: "media", bytes: wire.length, wire });
				return;
			}
			const plain = receiveKeys ? decryptRegularWire(receiveKeys, wire) : undefined;
			let kind = "control";
			if (plain && (plain.length === 519 || plain.length === 10)) {
				kind = "probe";
			} else if (plain) {
				try {
					const msg = decodePlanetMsg(plain);
					if (msg.mc?.bodyTag === MC_MSG.DATA_REQ) kind = "mc_data_req";
					else if (msg.scBytes) kind = "sc_keepalive";
					else if (msg.cc) kind = `cc_${msg.cc.bodyTag}`;
				} catch {
					kind = "control_undecoded";
				}
			}
			captured.push({ atMs, kind, bytes: wire.length, wire, plain });
		},
	});
	const route = {
		voipAddress: "127.0.0.1",
		voipUdpPort: 9,
		voipAddress6: "",
		hostMid: "u-host",
		token: "synthetic-group-token",
		fromZone: "JP",
		polarisZone: "JP",
		commParam: JSON.stringify({
			mpkey: btoa(String.fromCharCode(...peer.publicKey)),
		}),
		stnpk: "stnpk",
	} as never;

	await transport.connect({ route });
	const joined = await transport.joinGroupDetailed({ roomId: "c-room" });
	if (!joined.mediaReady) throw new Error("synthetic join did not establish media");

	// Example encoder defaults: signal music, no bitrate/bandwidth,
	// VBR off, 20 ms frames, prefix 00, loud tone then silence.
	const codec = await opusCodecFactory();
	const encoder = codec.newEncoder({
		sampleRate: 48_000,
		channels: 1,
		frameDurationMs: 20,
		signal: "music",
		vbr: false,
	});
	const frameCount = Math.floor(seconds * 25) * 2;
	const packets: Uint8Array[] = [];
	const frameActivity: boolean[] = [];
	const frameLevelsDb: number[] = [];
	let phase = 0;
	for (let i = 0; i < frameCount; i++) {
		const loud = i < frameCount * 0.75;
		const frame = new Int16Array(960);
		if (loud) {
			for (let j = 0; j < 960; j++) {
				frame[j] = Math.round(16000 * Math.sin(phase));
				phase += (2 * Math.PI * 784) / 48_000;
			}
		}
		const packet = encoder.encode({ samples: frame, sampleRate: 48_000, channels: 1 });
		if (!packet) throw new Error("encoder produced no packet");
		const prefixed = new Uint8Array(packet.length + 1);
		prefixed.set(packet, 1);
		packets.push(prefixed);
		frameActivity.push(frame.some((s) => s !== 0));
		let sum = 0;
		for (const s of frame) sum += s * s;
		const rms = Math.sqrt(sum / frame.length) / 32768;
		frameLevelsDb.push(rms > 0 ? 20 * Math.log10(rms) : -127);
	}
	encoder.close?.();
	const groupPackets = packetizeNativeGroupOpusPairs(packets, {
		inputPrefixBytes: 1,
		frameActivity,
	});
	for (const [i, payload] of groupPackets.entries()) {
		const levelDb = Math.max(frameLevelsDb[i * 2], frameLevelsDb[i * 2 + 1]);
		await transport.send(payload, {
			timestampStep: 1920,
			audioLevelDb: levelDb,
		});
		await new Promise((r) => setTimeout(r, 40));
	}
	// Let periodic timers (RTCP / keepalive) run past the audio.
	await new Promise((r) => setTimeout(r, 300));
	await transport.close();

	// ── Analysis ────────────────────────────────────────────────────
	const local = transport.localMediaOffer!;
	const audioContext = await deriveSrtpContext(
		derivePlanetMediaStreamKeying(local.material.mediaSecret, "AUDIO"),
	);
	const media = captured.filter((c) => c.kind === "media");
	const byPt = new Map<number, Captured[]>();
	for (const c of media) {
		const pt = c.wire[1] & 0x7f;
		byPt.set(pt, [...(byPt.get(pt) ?? []), c]);
	}
	const audioWire = byPt.get(120) ?? [];
	const audioRtp: Array<ReturnType<typeof parseRtp>> = [];
	const audioExtensions: number[][] = [];
	for (const c of audioWire) {
		const rtp = await srtpDecrypt(audioContext, c.wire);
		audioRtp.push(parseRtp(rtp));
		// Extension profile 0x0240, 2 words: bytes 16..24.
		audioExtensions.push([...rtp.subarray(16, 24)]);
	}
	const fecWire = byPt.get(127) ?? [];
	let fecScheme: string | undefined;
	let fecSsrc: number | undefined;
	if (fecWire.length > 0) {
		const fecRtp = parseRtp(await srtpDecrypt(audioContext, fecWire[0].wire));
		fecSsrc = fecRtp.ssrc;
		fecScheme = decodeGuessedPt127FecPayload(fecRtp.payload)?.scheme;
	}
	const keepaliveScheduled = debugEvents.find((e) => e.type === "keepalive_scheduled");
	const rtcp = media.filter((c) => (c.wire[1] & 0x7f) === 77);
	const fmt11 = rtcp.filter((c) => (c.wire[0] & 0x1f) === 11);
	const fmt12 = rtcp.filter((c) => (c.wire[0] & 0x1f) === 12);
	const u32 = (b: Uint8Array, off: number) =>
		((b[off] << 24) | (b[off + 1] << 16) | (b[off + 2] << 8) | b[off + 3]) >>> 0;
	const intervals = (list: Captured[]) => list.slice(1).map((c, i) => c.atMs - list[i].atMs);
	const median = (xs: number[]) =>
		xs.length ? [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)] : NaN;
	const probes = captured.filter((c) => c.kind === "probe");
	const keepalives = captured.filter((c) => c.kind === "sc_keepalive");
	const participate = captured.find((c) => c.kind === "participate");
	let displayName: string | undefined;
	if (participate?.plain) {
		const msg = decodePlanetMsg(participate.plain);
		const body = decodeFields(msg.cc!.bodyBytes!);
		const ue = body.find((f) => f.tag === 53)?.value;
		if (ue instanceof Uint8Array) {
			const name = decodeFields(ue).find((f) => f.tag === 2)?.value;
			if (name instanceof Uint8Array) displayName = new TextDecoder().decode(name);
		}
	}
	const extensions = audioExtensions;
	const loudExt = extensions.slice(10, Math.floor(extensions.length * 0.7));
	const quietExt = extensions.slice(-5);
	const markers = audioRtp.filter((p) => p.marker).length;
	const toc = audioRtp[10]?.payload[1];
	const prefixOk =
		audioRtp[0]?.payload[0] === 0x00 &&
		audioRtp[1]?.payload[0] === 0x00 &&
		audioRtp[2]?.payload[0] === 0x10;
	const tsStepOk = audioRtp.every(
		(p, i) => i === 0 || p.timestamp - audioRtp[i - 1].timestamp === 1920,
	);

	const checks: Check[] = [
		{
			name: "audio PT / SSRC (field61 tx)",
			native: "PT120, tx SSRC",
			observed: `PT120 x${audioWire.length}, ssrc=${audioRtp[0]?.ssrc}`,
			pass: audioWire.length > 0 && audioRtp[0]?.ssrc === 2001,
		},
		{
			name: "payload prefix 00,00,10 + EAS2 TOC",
			native: "00->10, TOC code3",
			observed: `prefixOk=${prefixOk} toc=0x${toc?.toString(16)}`,
			pass: prefixOk && (toc! & 3) === 3,
		},
		{
			name: "timestamp step / first ts",
			native: "1920, first %1920=960",
			observed: `stepOk=${tsStepOk} first=${audioRtp[0]?.timestamp}`,
			pass: tsStepOk && audioRtp[0]?.timestamp === 960,
		},
		{
			name: "RTCP FMT11 period",
			native: "200ms periodic",
			observed: `count=${fmt11.length} medianInterval=${median(intervals(fmt11))}ms`,
			pass: fmt11.length >= seconds * 4 && Math.abs(median(intervals(fmt11)) - 200) <= 60,
		},
		{
			name: "RTCP sender SSRC = xsrc",
			native: "6803",
			observed: fmt11.length ? String(u32(fmt11[0].wire, 4)) : "none",
			pass: fmt11.length > 0 && u32(fmt11[0].wire, 4) === 6803,
		},
		{
			name: "RTCP FMT11 length",
			native: "44B dominant",
			observed: fmt11.length ? `${median(fmt11.map((c) => c.bytes))}B` : "none",
			pass: fmt11.length > 0 && median(fmt11.map((c) => c.bytes)) === 44,
		},
		{
			name: "RTCP FMT12 period",
			native: "~5.05s periodic",
			observed: `count=${fmt12.length}`,
			pass: fmt12.length >= 1,
		},
		{
			name: "ALI extension loud",
			native: "activity 0x68, level ~25",
			observed: loudExt.length
				? `activity=0x${loudExt[0][3]?.toString(16)} level=${loudExt[0][4]} variants=${new Set(loudExt.map((e) => e.join(","))).size}`
				: "none",
			pass: loudExt.length > 0 && loudExt.every((e) => e[3] === 0x68 && e[4] <= 40),
		},
		{
			name: "ALI extension quiet",
			native: "activity 0x00/0x40, level 127",
			observed: quietExt.length
				? `activity=0x${quietExt.at(-1)![3]?.toString(16)} level=${quietExt.at(-1)![4]}`
				: "none",
			pass: quietExt.length > 0 && quietExt.at(-1)![3] <= 0x40 && quietExt.at(-1)![4] >= 100,
		},
		{
			name: "participate display_name",
			native: "ue_extra_info.display_name present",
			observed: displayName ?? "absent",
			pass: displayName === DISPLAY_NAME,
		},
		{
			name: "pinhole probes",
			native: "none in group join",
			observed: `count=${probes.length}`,
			pass: probes.length === 0,
		},
		{
			name: "SC keepalive",
			native: "~135B every 10s (initial + periodic)",
			observed: `count=${keepalives.length} bytes=${keepalives.map((c) => c.bytes).join(",")} scheduledIntervalMs=${keepaliveScheduled?.intervalMs ?? "none"}`,
			// A short run cannot observe the 10s repeat; the initial SC
			// must exist and the scheduled interval must be the native
			// 10s (the periodic timer itself is unit-tested).
			pass: keepalives.length >= 1 && keepaliveScheduled?.intervalMs === 10_000,
		},
		{
			name: "marker packets",
			native: "first + talk-spurt restarts",
			observed: `count=${markers}`,
			pass: markers >= 1,
		},
		{
			// Presence/shape only: the payload format is guessed, the
			// native format is undetermined (SRTP ciphertext only).
			name: "PT127 FEC companion (guessed payload)",
			native: "259pkt alongside PT120",
			observed: `count=${fecWire.length} ssrc=${fecSsrc} scheme=${fecScheme} (guessed format, native payload undetermined)`,
			pass: fecWire.length > 0 && fecScheme !== undefined,
		},
	];

	return checks;
}

function printChecks(checks: Check[], seconds: number): number {
	console.log(
		`group-call shape verification (example conditions, ${seconds}s synthetic, no network)`,
	);
	for (const c of checks) {
		console.log(`${c.pass ? "PASS" : "DIFF"} ${c.name}: native=${c.native} observed=${c.observed}`);
	}
	const diffs = checks.filter((c) => !c.pass);
	console.log(
		`result: ${checks.length - diffs.length}/${checks.length} match, ${diffs.length} diff`,
	);
	return diffs.length;
}

const FIX_CHECKS: Array<{
	key: keyof GroupNativeShapeFixes;
	label: string;
	checks: string[];
}> = [
	{
		key: "rtcpFeedback",
		label: "RTCP feedback period + sender SSRC",
		checks: [
			"RTCP FMT11 period",
			"RTCP sender SSRC = xsrc",
			"RTCP FMT11 length",
			"RTCP FMT12 period",
		],
	},
	{
		key: "audioLevelExtension",
		label: "dynamic ALI extension",
		checks: ["ALI extension loud", "ALI extension quiet", "marker packets"],
	},
	{
		key: "participateDisplayName",
		label: "participate display_name",
		checks: ["participate display_name"],
	},
	{
		key: "probeRemovalAndScKeepalive",
		label: "probe removal + SC keepalive",
		checks: ["pinhole probes", "SC keepalive"],
	},
];

async function main(): Promise<void> {
	const checks = await runScenario(SECONDS);
	const diffs = printChecks(checks, SECONDS);
	if (strict && diffs > 0) process.exitCode = 1;
	if (!ablation) return;
	// Each fix off in turn, against the all-on baseline above. The
	// decisive fix is not isolated yet; this lists exactly which
	// shape items each fix is responsible for.
	const ablationSeconds = secondsArg >= 0 ? SECONDS : Math.min(SECONDS, 2);
	const baseline = ablationSeconds === SECONDS ? checks : await runScenario(ablationSeconds);
	console.log(`\nablation (${ablationSeconds}s per scenario, baseline = all four fixes on)`);
	// Packet counts and byte lengths jitter between runs; compare
	// shape, not exact counts.
	const normalize = (observed: string | undefined) =>
		(observed ?? "").replace(/count=\d+/g, "count=N").replace(/bytes=[\d,]+/g, "bytes=N");
	for (const fix of FIX_CHECKS) {
		const off = await runScenario(ablationSeconds, { [fix.key]: false });
		console.log(`\nfix off: ${fix.label} (${fix.key})`);
		for (const name of fix.checks) {
			const base = baseline.find((c) => c.name === name);
			const ablated = off.find((c) => c.name === name);
			const changed = normalize(base?.observed) !== normalize(ablated?.observed);
			console.log(
				`  ${changed ? "CHANGED" : "same   "} ${name}: on=[${base?.observed}] off=[${ablated?.observed}]`,
			);
		}
		const otherDiffs = off.filter(
			(c) =>
				!fix.checks.includes(c.name) &&
				normalize(baseline.find((b) => b.name === c.name)?.observed) !== normalize(c.observed),
		);
		for (const c of otherDiffs) {
			console.log(`  also changed: ${c.name}: off=[${c.observed}]`);
		}
	}
}

await main();
