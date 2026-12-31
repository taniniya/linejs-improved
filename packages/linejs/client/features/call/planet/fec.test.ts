import { assert, test } from "vite-plus/test";
import {
	decodeGuessedPt127FecPayload,
	GuessedPt127FecDecoder,
	GuessedPt127FecEncoder,
	resolveGuessedPt127FecSsrc,
} from "./fec.ts";

function packet(seq: number, fill: number, length = 10) {
	return {
		seq,
		timestamp: 960 + seq * 1920,
		marker: seq === 0,
		payloadType: 120,
		payload: new Uint8Array(length).fill(fill),
	};
}

test("xor FEC recovers one missing packet from the window", () => {
	const encoder = new GuessedPt127FecEncoder({ scheme: "xor", groupSize: 2 });
	const decoder = new GuessedPt127FecDecoder();
	const p0 = packet(10, 0x11, 12);
	const p1 = packet(11, 0x22, 8);
	assert.deepEqual(encoder.push(p0), []);
	const [emission] = encoder.push(p1);
	assert.deepEqual(emission.scheme, "xor");
	assert.deepEqual(emission.protectedSeq, 11);
	assert.deepEqual(emission.protectedCount, 2);
	// p0 arrived, p1 was lost.
	decoder.observeAudio(2001, p0);
	const recovered = decoder.recover(2001, emission.payload);
	assert.deepEqual(recovered.length, 1);
	assert.deepEqual(recovered[0].seq, 11);
	assert.deepEqual(recovered[0].timestamp, p1.timestamp);
	assert.deepEqual(recovered[0].payloadType, 120);
	assert.deepEqual(recovered[0].payload, p1.payload);
	// A second copy of the same FEC recovers nothing new.
	assert.deepEqual(decoder.recover(2001, emission.payload), []);
});

test("xor FEC sliding window recovers a middle loss", () => {
	const encoder = new GuessedPt127FecEncoder({ scheme: "xor", groupSize: 3 });
	const decoder = new GuessedPt127FecDecoder();
	const packets = [packet(20, 1), packet(21, 2), packet(22, 3), packet(23, 4)];
	const emissions = packets.flatMap((p) => encoder.push(p));
	assert.deepEqual(emissions.length, 2);
	decoder.observeAudio(7, packets[0]);
	decoder.observeAudio(7, packets[2]);
	decoder.observeAudio(7, packets[3]);
	const recovered = decoder.recover(7, emissions[0].payload);
	assert.deepEqual(recovered.length, 1);
	assert.deepEqual(recovered[0].seq, 21);
	assert.deepEqual(recovered[0].payload, packets[1].payload);
});

test("xor FEC with two missing packets recovers nothing", () => {
	const encoder = new GuessedPt127FecEncoder({ scheme: "xor", groupSize: 2 });
	const decoder = new GuessedPt127FecDecoder();
	encoder.push(packet(30, 1));
	const [emission] = encoder.push(packet(31, 2));
	assert.deepEqual(decoder.recover(7, emission.payload), []);
});

test("redundant-copy FEC carries the previous packet verbatim", () => {
	const encoder = new GuessedPt127FecEncoder({ scheme: "redundant-copy" });
	const decoder = new GuessedPt127FecDecoder();
	const p0 = packet(40, 0x55, 9);
	assert.deepEqual(encoder.push(p0), []);
	const [emission] = encoder.push(packet(41, 0x66, 9));
	assert.deepEqual(emission.protectedSeq, 40);
	const decoded = decodeGuessedPt127FecPayload(emission.payload);
	assert.deepEqual(decoded?.scheme, "redundant-copy");
	assert.deepEqual(decoded?.body, p0.payload);
	const recovered = decoder.recover(9, emission.payload);
	assert.deepEqual(recovered.length, 1);
	assert.deepEqual(recovered[0].seq, 40);
	assert.deepEqual(recovered[0].marker, false);
	assert.deepEqual(recovered[0].payload, p0.payload);
});

test("FEC recovery handles sequence wrap", () => {
	const encoder = new GuessedPt127FecEncoder({ scheme: "xor", groupSize: 2 });
	const decoder = new GuessedPt127FecDecoder();
	const p0 = { ...packet(0xffff, 3), timestamp: 1000 };
	const p1 = { ...packet(0, 4), timestamp: 2920 };
	encoder.push(p0);
	const [emission] = encoder.push(p1);
	decoder.observeAudio(5, p1);
	const recovered = decoder.recover(5, emission.payload);
	assert.deepEqual(recovered.length, 1);
	assert.deepEqual(recovered[0].seq, 0xffff);
	assert.deepEqual(recovered[0].payload, p0.payload);
});

test("unrecognized PT127 payloads are dropped, not thrown", () => {
	const decoder = new GuessedPt127FecDecoder();
	assert.deepEqual(decoder.recover(1, new Uint8Array(0)), []);
	assert.deepEqual(decoder.recover(1, new Uint8Array(40).fill(0x7f)), []);
	assert.deepEqual(decodeGuessedPt127FecPayload(new Uint8Array([0xa2, 99])), undefined);
});

test("PT127 SSRC relation is configurable", () => {
	assert.deepEqual(resolveGuessedPt127FecSsrc(2001, undefined), 2002);
	assert.deepEqual(resolveGuessedPt127FecSsrc(2001, "same-as-audio"), 2001);
	assert.deepEqual(resolveGuessedPt127FecSsrc(2001, "audio-plus-one"), 2002);
	assert.deepEqual(resolveGuessedPt127FecSsrc(2001, { offset: 0x30 }), 2049);
	assert.deepEqual(resolveGuessedPt127FecSsrc(2001, 4242), 4242);
});
