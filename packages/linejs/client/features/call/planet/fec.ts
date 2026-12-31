/**
 * PT127 FEC companion stream for group calls.
 *
 * GUESSED PAYLOAD FORMAT — NOT DETERMINED FROM THE NATIVE CLIENT.
 *
 * What is known: the native app sends a PT127 FEC stream alongside
 * the PT120 audio stream in group calls, and the group participate
 * offer already advertises a PT127 record (huygens_strm_fec with the
 * same local/remote source IDs as the audio stream). What is not
 * known: the PT127 payload format itself. Captures only show SRTP
 * ciphertext, so the byte layout below is an invented, self-
 * describing format that lets this library protect and recover its
 * own audio packets. It must not be read as the native format, and
 * whether the native peer accepts or ignores these packets is
 * unverified on a real device. The scheme is replaceable so the
 * real format can be dropped in once it is determined.
 *
 * Guessed layout (all integers big-endian):
 *   [0]    0xa1 = redundant-copy, 0xa2 = xor
 *   [1]    protected packet count
 *   [2]    marker bitmap of the protected packets (bit i = packet i)
 *   [3]    protected payload type (e.g. 120)
 *   [4..5] sequence number of the first protected packet
 *   [6..9] RTP timestamp of the first protected packet
 *   [10..11] timestamp step between protected packets
 *   then count * u16 payload lengths, then the body:
 *   redundant-copy: the single protected payload, verbatim
 *   xor: bytewise XOR of the protected payloads, zero-padded to
 *        the longest one
 */

export const PT127_FEC_PAYLOAD_TYPE = 127;

export type GuessedPt127FecScheme = "redundant-copy" | "xor";

/**
 * How the PT127 stream SSRC relates to the audio SSRC. The
 * participate offer's FEC record carries the same source IDs as
 * the audio record, but reusing the audio SSRC with an independent
 * sequence space would reuse SRTP keystream (same SSRC + seq), so
 * the default is "audio-plus-one". The native wire SSRC relation
 * is unverified either way.
 */
export type GuessedPt127FecSsrcMode =
	| "same-as-audio"
	| "audio-plus-one"
	| { offset: number }
	| number;

export interface GuessedPt127FecOptions {
	/** Guessed payload scheme. Default "xor". */
	scheme?: GuessedPt127FecScheme;
	/**
	 * XOR window size: each FEC packet protects this many recent
	 * audio packets and can recover any one of them. Default 2,
	 * clamped to 2..8. Ignored by "redundant-copy".
	 */
	groupSize?: number;
	/** SSRC relation to the audio stream. Default "audio-plus-one". */
	ssrcMode?: GuessedPt127FecSsrcMode;
	/**
	 * "own" runs an independent PT127 sequence counter (default);
	 * "mirror-protected" reuses the newest protected audio seq.
	 */
	seqMode?: "own" | "mirror-protected";
	/** Payload type of the companion stream. Default 127. */
	payloadType?: number;
	/**
	 * Recover missing audio from inbound PT127 packets that match
	 * the guessed format. Default true. Unrecognized payloads
	 * (including the real native format) are dropped silently.
	 */
	receiveRecovery?: boolean;
}

export interface GuessedPt127FecProtectedPacket {
	seq: number;
	timestamp: number;
	marker?: boolean;
	payloadType?: number;
	payload: Uint8Array;
}

export interface GuessedPt127FecEmission {
	/** Guessed-format FEC payload, ready to wrap in RTP/SRTP. */
	payload: Uint8Array;
	scheme: GuessedPt127FecScheme;
	/** Newest protected audio packet (for seq/timestamp mirroring). */
	protectedSeq: number;
	protectedTimestamp: number;
	protectedCount: number;
}

export interface GuessedPt127FecRecoveredPacket {
	seq: number;
	timestamp: number;
	marker: boolean;
	payloadType: number;
	payload: Uint8Array;
}

const MAGIC_COPY = 0xa1;
const MAGIC_XOR = 0xa2;
const HEADER_LEN = 12;
const MAX_GROUP_SIZE = 8;

function clampGroupSize(value: number | undefined): number {
	if (value === undefined || !Number.isFinite(value)) return 2;
	return Math.min(MAX_GROUP_SIZE, Math.max(2, Math.floor(value)));
}

/** Resolve the PT127 SSRC from the audio SSRC (guessed relation). */
export function resolveGuessedPt127FecSsrc(
	audioSsrc: number,
	mode: GuessedPt127FecSsrcMode | undefined,
): number {
	if (mode === "same-as-audio") return audioSsrc >>> 0;
	if (mode === undefined || mode === "audio-plus-one") {
		return (audioSsrc + 1) >>> 0;
	}
	if (typeof mode === "number") return mode >>> 0;
	return (audioSsrc + mode.offset) >>> 0;
}

/** Encode one guessed-format FEC payload protecting `packets`. */
export function encodeGuessedPt127FecPayload(
	scheme: GuessedPt127FecScheme,
	packets: GuessedPt127FecProtectedPacket[],
): Uint8Array {
	if (packets.length === 0 || packets.length > MAX_GROUP_SIZE) {
		throw new Error("PT127 FEC protects 1..8 packets");
	}
	if (scheme === "redundant-copy" && packets.length !== 1) {
		throw new Error("redundant-copy FEC protects exactly one packet");
	}
	for (const packet of packets) {
		if (packet.payload.length > 0xffff) {
			throw new Error("PT127 FEC payload too large");
		}
	}
	const bodyLen =
		scheme === "redundant-copy"
			? packets[0].payload.length
			: Math.max(...packets.map((p) => p.payload.length));
	const out = new Uint8Array(HEADER_LEN + packets.length * 2 + bodyLen);
	out[0] = scheme === "redundant-copy" ? MAGIC_COPY : MAGIC_XOR;
	out[1] = packets.length;
	out[2] = packets.reduce((bits, p, i) => bits | (p.marker ? 1 << i : 0), 0);
	out[3] = (packets[0].payloadType ?? 120) & 0x7f;
	out[4] = (packets[0].seq >>> 8) & 0xff;
	out[5] = packets[0].seq & 0xff;
	const ts = packets[0].timestamp >>> 0;
	out[6] = (ts >>> 24) & 0xff;
	out[7] = (ts >>> 16) & 0xff;
	out[8] = (ts >>> 8) & 0xff;
	out[9] = ts & 0xff;
	const step = packets.length > 1 ? (packets[1].timestamp - packets[0].timestamp) >>> 0 : 1920;
	out[10] = (step >>> 8) & 0xff;
	out[11] = step & 0xff;
	packets.forEach((packet, i) => {
		out[HEADER_LEN + i * 2] = (packet.payload.length >>> 8) & 0xff;
		out[HEADER_LEN + i * 2 + 1] = packet.payload.length & 0xff;
	});
	const body = out.subarray(HEADER_LEN + packets.length * 2);
	if (scheme === "redundant-copy") {
		body.set(packets[0].payload);
	} else {
		for (const packet of packets) {
			for (let i = 0; i < packet.payload.length; i++) {
				body[i] ^= packet.payload[i];
			}
		}
	}
	return out;
}

export interface DecodedGuessedPt127FecPayload {
	scheme: GuessedPt127FecScheme;
	protectedCount: number;
	markerBitmap: number;
	payloadType: number;
	baseSeq: number;
	baseTimestamp: number;
	timestampStep: number;
	payloadLengths: number[];
	body: Uint8Array;
}

/**
 * Decode a guessed-format FEC payload. Returns undefined for
 * anything that does not match the guessed layout — including the
 * real native PT127 payload, whose format is undetermined — so
 * callers can drop it without affecting audio reception.
 */
export function decodeGuessedPt127FecPayload(
	payload: Uint8Array,
): DecodedGuessedPt127FecPayload | undefined {
	if (payload.length < HEADER_LEN) return undefined;
	const scheme =
		payload[0] === MAGIC_COPY ? "redundant-copy" : payload[0] === MAGIC_XOR ? "xor" : undefined;
	if (!scheme) return undefined;
	const count = payload[1];
	if (count < 1 || count > MAX_GROUP_SIZE) return undefined;
	if (scheme === "redundant-copy" && count !== 1) return undefined;
	if (payload.length < HEADER_LEN + count * 2) return undefined;
	const payloadLengths: number[] = [];
	for (let i = 0; i < count; i++) {
		payloadLengths.push((payload[HEADER_LEN + i * 2] << 8) | payload[HEADER_LEN + i * 2 + 1]);
	}
	const body = payload.subarray(HEADER_LEN + count * 2);
	const expectedBodyLen =
		scheme === "redundant-copy" ? payloadLengths[0] : Math.max(...payloadLengths);
	if (body.length !== expectedBodyLen) return undefined;
	return {
		scheme,
		protectedCount: count,
		markerBitmap: payload[2],
		payloadType: payload[3] & 0x7f,
		baseSeq: (payload[4] << 8) | payload[5],
		baseTimestamp: ((payload[6] << 24) | (payload[7] << 16) | (payload[8] << 8) | payload[9]) >>> 0,
		timestampStep: (payload[10] << 8) | payload[11],
		payloadLengths,
		body: new Uint8Array(body),
	};
}

/**
 * Sender side. Feed every outgoing audio packet; each call returns
 * the FEC payloads to send alongside it (usually zero or one).
 * Both schemes protect already-sent packets, so the first audio
 * packet has no companion yet.
 */
export class GuessedPt127FecEncoder {
	#scheme: GuessedPt127FecScheme;
	#groupSize: number;
	#recent: GuessedPt127FecProtectedPacket[] = [];

	constructor(opts: GuessedPt127FecOptions = {}) {
		this.#scheme = opts.scheme ?? "xor";
		this.#groupSize = clampGroupSize(opts.groupSize);
	}

	get scheme(): GuessedPt127FecScheme {
		return this.#scheme;
	}

	push(packet: GuessedPt127FecProtectedPacket): GuessedPt127FecEmission[] {
		const stored: GuessedPt127FecProtectedPacket = {
			...packet,
			payload: new Uint8Array(packet.payload),
		};
		if (this.#scheme === "redundant-copy") {
			const previous = this.#recent[0];
			this.#recent = [stored];
			if (!previous) return [];
			return [this.#emit([previous])];
		}
		this.#recent.push(stored);
		if (this.#recent.length > this.#groupSize) this.#recent.shift();
		if (this.#recent.length < this.#groupSize) return [];
		return [this.#emit([...this.#recent])];
	}

	/** Emit protection for the tail packet(s) at end of stream. */
	flush(): GuessedPt127FecEmission[] {
		if (this.#recent.length === 0) return [];
		if (this.#scheme === "redundant-copy") {
			const last = this.#recent[0];
			this.#recent = [];
			return [this.#emit([last])];
		}
		if (this.#recent.length < 2) {
			this.#recent = [];
			return [];
		}
		const window = [...this.#recent];
		this.#recent = [];
		return [this.#emit(window)];
	}

	#emit(packets: GuessedPt127FecProtectedPacket[]): GuessedPt127FecEmission {
		const newest = packets[packets.length - 1];
		return {
			payload: encodeGuessedPt127FecPayload(this.#scheme, packets),
			scheme: this.#scheme,
			protectedSeq: newest.seq & 0xffff,
			protectedTimestamp: newest.timestamp >>> 0,
			protectedCount: packets.length,
		};
	}
}

const MAX_HISTORY = 256;

/**
 * Receiver side. Observe every received audio packet, then feed
 * PT127 payloads to recover(); it returns audio packets that were
 * missing and could be reconstructed. Anything unrecognized or
 * unrecoverable yields an empty list.
 */
export class GuessedPt127FecDecoder {
	#history = new Map<string, Uint8Array>();

	observeAudio(ssrc: number, packet: GuessedPt127FecProtectedPacket): void {
		this.#remember(ssrc, packet.seq & 0xffff, packet.payload);
	}

	recover(ssrc: number, fecPayload: Uint8Array): GuessedPt127FecRecoveredPacket[] {
		const decoded = decodeGuessedPt127FecPayload(fecPayload);
		if (!decoded) return [];
		const seqs = Array.from(
			{ length: decoded.protectedCount },
			(_, i) => (decoded.baseSeq + i) & 0xffff,
		);
		const known = seqs.map((seq) => this.#history.get(this.#key(ssrc, seq)));
		const missing = seqs.map((seq, i) => ({ seq, i })).filter(({ i }) => known[i] === undefined);
		if (missing.length !== 1) return [];
		const { seq, i } = missing[0];
		const length = decoded.payloadLengths[i];
		let payload: Uint8Array;
		if (decoded.scheme === "redundant-copy") {
			payload = new Uint8Array(decoded.body.subarray(0, length));
		} else {
			const body = new Uint8Array(decoded.body);
			known.forEach((knownPayload, j) => {
				if (j === i || !knownPayload) return;
				for (let k = 0; k < knownPayload.length; k++) {
					body[k] ^= knownPayload[k];
				}
			});
			payload = body.subarray(0, length);
		}
		this.#remember(ssrc, seq, payload);
		return [
			{
				seq,
				timestamp: (decoded.baseTimestamp + i * decoded.timestampStep) >>> 0,
				marker: (decoded.markerBitmap & (1 << i)) !== 0,
				payloadType: decoded.payloadType,
				payload: new Uint8Array(payload),
			},
		];
	}

	#key(ssrc: number, seq: number): string {
		return `${ssrc >>> 0}:${seq}`;
	}

	#remember(ssrc: number, seq: number, payload: Uint8Array): void {
		const key = this.#key(ssrc, seq);
		if (!this.#history.has(key) && this.#history.size >= MAX_HISTORY) {
			const oldest = this.#history.keys().next().value;
			if (oldest !== undefined) this.#history.delete(oldest);
		}
		this.#history.set(key, new Uint8Array(payload));
	}
}
