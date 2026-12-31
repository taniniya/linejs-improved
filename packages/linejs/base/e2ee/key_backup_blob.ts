import { Buffer } from "node:buffer";
import crypto from "node:crypto";
import { type BackupValue, decodeBackupMessagePack } from "./key_backup.ts";

/**
 * Structural inspection of E2EE key-backup blobs.
 *
 * The blobs exchanged with `/EKBS4` and `/LKBS4` are MessagePack arrays
 * (see `key_backup.ts`), but the server returns them as Thrift `binary`
 * fields, which surface here as binary strings, and other tooling may hand
 * over base64 or JSON. This module identifies which encoding a blob uses
 * and describes its shape — field positions, types, and lengths — without
 * ever returning the values, so a real blob can be diagnosed from a log
 * line without leaking key material.
 *
 * Meanings attached to positions follow the layouts implemented in
 * `key_backup.ts`. Entries flagged `inferred` are not confirmed against a
 * real account; they are the best current reading of the format.
 */

export type BackupBlobFormat =
	| "messagepack"
	| "base64-messagepack"
	| "json"
	| "base64-json"
	| "thrift-compact"
	| "protobuf"
	| "unknown";

export type BackupBlobKind =
	| "v1-header-or-claim"
	| "v1-payload"
	| "v1-recovery-key"
	| "lifetime-v3-header"
	| "lifetime-v3-claim"
	| "lifetime-v2-payload"
	| "lifetime-v2-recovery-key"
	| "unknown";

export interface BackupBlobField {
	/** Dotted position, e.g. "3" or "3.0.1" for nested arrays/structs. */
	path: string;
	/** Array index or Thrift/Protobuf field number at this position. */
	index: number;
	type:
		| "null"
		| "boolean"
		| "integer"
		| "string"
		| "binary"
		| "array"
		| "object"
		| "struct"
		| "list"
		| "map"
		| "double"
		| "varint"
		| "fixed32"
		| "fixed64"
		| "length-delimited";
	/** Byte length for binary/string, element count for array/list/map. */
	length?: number;
	/** Known role of this position, when the layout is recognised. */
	meaning?: string;
	/** True when the meaning is inferred, not confirmed on a real account. */
	inferred?: boolean;
}

export interface BackupBlobInspection {
	format: BackupBlobFormat;
	kind: BackupBlobKind;
	/** Length of the decoded blob in bytes. */
	byteLength: number;
	/** First 16 hex chars of the SHA-256 of the decoded blob. */
	fingerprint: string;
	/** Format version marker (first array element), when present. */
	version?: number;
	fields: BackupBlobField[];
	/** Paths whose position has no known meaning in the recognised layout. */
	unknownFields: string[];
	/** Why the blob could not be parsed further, when format is "unknown". */
	error?: string;
}

const MEANINGS: Record<string, Record<string, { meaning: string; inferred?: boolean }>> = {
	"v1-header-or-claim": {
		"0": { meaning: "version (2)" },
		"1": { meaning: "timestamp" },
		"2": { meaning: "ephemeral P-256 public key (x||y)" },
		"3": { meaning: "SGX wrappings" },
		"3.*.0": { meaning: "SGX public key (x||y)" },
		"3.*.1": { meaning: "wrapped shared value (header) or claim seed (claim)" },
		"4": { meaning: "payload SHA-256 (header) or encrypted PIN factor hash (claim)" },
	},
	"v1-payload": {
		"0": { meaning: "version (1)" },
		"1": { meaning: "entry metadata list" },
		"1.*.0": {
			meaning: "entry type (1=private key, 2=PIN, 3=master key; inferred)",
			inferred: true,
		},
		"1.*.1": {
			meaning: "keyId (type 1) or master-key timestamp (type 3); inferred",
			inferred: true,
		},
		"2": { meaning: "AES-128-GCM ciphertext of the entry values" },
	},
	"v1-recovery-key": {
		"0": { meaning: "version (1)" },
		"1": { meaning: "encrypted payload seed" },
	},
	"lifetime-v3-header": {
		"0": { meaning: "version (3)" },
		"1": { meaning: "mid" },
		"2": { meaning: "header timestamp (order inferred)", inferred: true },
		"3": { meaning: "master-key timestamp (order inferred)", inferred: true },
		"4": { meaning: "ephemeral P-256 public key (x||y)" },
		"5": { meaning: "SGX wrappings" },
		"5.*.0": { meaning: "SGX public key (x||y)" },
		"5.*.1": { meaning: "wrapped header seed" },
		"6": { meaning: "factor slots" },
		"6.*.0": { meaning: "factor type (1 or 2)" },
		"6.*.1": { meaning: "slot ciphertext" },
	},
	"lifetime-v3-claim": {
		"0": { meaning: "version (3)" },
		"1": { meaning: "mid" },
		"2": { meaning: "claim timestamp" },
		"3": { meaning: "ephemeral P-256 public key (x||y)" },
		"4": { meaning: "SGX wrappings" },
		"4.*.0": { meaning: "SGX public key (x||y)" },
		"4.*.1": { meaning: "wrapped claim seed" },
		"5": { meaning: "factor type (1 or 2)" },
		"6": { meaning: "encrypted factor hash" },
	},
	"lifetime-v2-payload": {
		"0": { meaning: "version (2)" },
		"1": { meaning: "content type (1=LetterSealing key, 2=InitialFullSync key)" },
		"2": { meaning: "content timestamp (order inferred)", inferred: true },
		"3": { meaning: "master-key timestamp (order inferred)", inferred: true },
		"4": { meaning: "payload salt" },
		"5": { meaning: "LetterSealing public key (type 1) or ciphertext (type 2)" },
		"6": { meaning: "ciphertext (type 1)" },
	},
	"lifetime-v2-recovery-key": {
		"0": { meaning: "version (2)" },
		"1": { meaning: "recovery timestamp" },
		"2": { meaning: "encrypted master key" },
	},
};

function isInt(v: BackupValue): v is number | bigint {
	return typeof v === "number" || typeof v === "bigint";
}

function binLen(v: BackupValue): number | undefined {
	return Buffer.isBuffer(v) ? v.length : undefined;
}

/** Recognise the layout of a decoded MessagePack backup blob by shape. */
export function classifyBackupBlob(value: BackupValue): BackupBlobKind {
	if (!Array.isArray(value) || !value.length || !isInt(value[0])) return "unknown";
	const v = Number(value[0]);
	if (v === 1 && value.length === 3 && Array.isArray(value[1]) && binLen(value[2]) !== undefined) {
		return "v1-payload";
	}
	if (v === 1 && value.length === 2 && binLen(value[1]) === 16) return "v1-recovery-key";
	if (
		v === 2 &&
		value.length === 5 &&
		isInt(value[1]) &&
		binLen(value[2]) === 64 &&
		Array.isArray(value[3]) &&
		binLen(value[4]) === 32
	)
		return "v1-header-or-claim";
	if (
		v === 2 &&
		(value[1] === 1 || value[1] === 2) &&
		isInt(value[2]) &&
		isInt(value[3]) &&
		binLen(value[4]) === 16
	)
		return "lifetime-v2-payload";
	if (v === 2 && value.length === 3 && isInt(value[1]) && binLen(value[2]) === 32) {
		return "lifetime-v2-recovery-key";
	}
	if (
		v === 3 &&
		binLen(value[1]) === 33 &&
		isInt(value[2]) &&
		isInt(value[3]) &&
		binLen(value[4]) === 64 &&
		Array.isArray(value[5]) &&
		Array.isArray(value[6])
	)
		return "lifetime-v3-header";
	if (
		v === 3 &&
		binLen(value[1]) === 33 &&
		isInt(value[2]) &&
		binLen(value[3]) === 64 &&
		Array.isArray(value[4]) &&
		isInt(value[5]) &&
		binLen(value[6]) === 32
	)
		return "lifetime-v3-claim";
	return "unknown";
}

function meaningFor(
	kind: BackupBlobKind,
	path: string,
): { meaning: string; inferred?: boolean } | undefined {
	const table = MEANINGS[kind];
	if (!table) return undefined;
	if (table[path]) return table[path];
	const parts = path.split(".");
	for (let i = 1; i < parts.length; i++) {
		const wildcard = parts.map((p, j) => (j === i ? "*" : p)).join(".");
		if (table[wildcard]) return table[wildcard];
	}
	return undefined;
}

function describeValue(
	value: BackupValue,
	kind: BackupBlobKind,
	path: string,
	index: number,
	fields: BackupBlobField[],
	unknownFields: string[],
	depth: number,
): void {
	const known = meaningFor(kind, path);
	if (kind !== "unknown" && depth <= 2 && !known) unknownFields.push(path);
	const base: BackupBlobField = {
		path,
		index,
		type: "null",
		...(known ? { meaning: known.meaning, ...(known.inferred ? { inferred: true } : {}) } : {}),
	};
	if (value === null) fields.push(base);
	else if (typeof value === "boolean") fields.push({ ...base, type: "boolean" });
	else if (isInt(value)) fields.push({ ...base, type: "integer" });
	else if (typeof value === "string") {
		fields.push({ ...base, type: "string", length: Buffer.byteLength(value) });
	} else if (Buffer.isBuffer(value)) {
		fields.push({ ...base, type: "binary", length: value.length });
	} else if (Array.isArray(value)) {
		fields.push({ ...base, type: "array", length: value.length });
		if (depth < 6) {
			value.forEach((item, i) =>
				describeValue(item, kind, `${path}.${i}`, i, fields, unknownFields, depth + 1),
			);
		}
	}
}

function describeJson(
	value: unknown,
	path: string,
	index: number,
	fields: BackupBlobField[],
	depth: number,
): void {
	if (value === null) fields.push({ path, index, type: "null" });
	else if (typeof value === "boolean") fields.push({ path, index, type: "boolean" });
	else if (typeof value === "number") fields.push({ path, index, type: "integer" });
	else if (typeof value === "string")
		fields.push({ path, index, type: "string", length: Buffer.byteLength(value) });
	else if (Array.isArray(value)) {
		fields.push({ path, index, type: "array", length: value.length });
		if (depth < 6)
			value.forEach((item, i) => describeJson(item, `${path}.${i}`, i, fields, depth + 1));
	} else if (typeof value === "object") {
		const keys = Object.keys(value as Record<string, unknown>);
		fields.push({ path, index, type: "object", length: keys.length });
		if (depth < 6) {
			keys.forEach((key, i) =>
				describeJson(
					(value as Record<string, unknown>)[key],
					`${path}.${key}`,
					i,
					fields,
					depth + 1,
				),
			);
		}
	}
}

/** Generic Thrift Compact struct walk; returns fields or undefined. */
function describeThriftCompact(bytes: Buffer): BackupBlobField[] | undefined {
	const fields: BackupBlobField[] = [];
	let p = 0;
	const varint = (): bigint => {
		let result = 0n;
		let shift = 0n;
		for (;;) {
			if (p >= bytes.length || shift > 70n) throw new Error("varint");
			const b = bytes[p++];
			result |= BigInt(b & 0x7f) << shift;
			if (!(b & 0x80)) return result;
			shift += 7n;
		}
	};
	const skip = (type: number, path: string, index: number, depth: number): void => {
		if (depth > 16) throw new Error("depth");
		switch (type) {
			case 1:
			case 2:
				fields.push({ path, index, type: "boolean" });
				return;
			case 3:
				if (p >= bytes.length) throw new Error("byte");
				p++;
				fields.push({ path, index, type: "integer", length: 1 });
				return;
			case 4:
			case 5:
			case 6:
				varint();
				fields.push({ path, index, type: "integer" });
				return;
			case 7:
				if (p + 8 > bytes.length) throw new Error("double");
				p += 8;
				fields.push({ path, index, type: "double", length: 8 });
				return;
			case 8: {
				const len = Number(varint());
				if (len < 0 || p + len > bytes.length) throw new Error("binary");
				p += len;
				fields.push({ path, index, type: "binary", length: len });
				return;
			}
			case 9:
			case 10: {
				if (p >= bytes.length) throw new Error("list");
				const head = bytes[p++];
				const elemType = head & 0x0f;
				let size = head >> 4;
				if (size === 15) size = Number(varint());
				if (size < 0 || size > 1_000_000) throw new Error("list size");
				fields.push({ path, index, type: "list", length: size });
				for (let i = 0; i < size; i++) skip(elemType, `${path}.${i}`, i, depth + 1);
				return;
			}
			case 11: {
				const size = Number(varint());
				if (size < 0 || size > 1_000_000) throw new Error("map size");
				fields.push({ path, index, type: "map", length: size });
				if (size > 0) {
					if (p >= bytes.length) throw new Error("map");
					const kv = bytes[p++];
					for (let i = 0; i < size; i++) {
						skip(kv >> 4, `${path}.${i}.key`, i, depth + 1);
						skip(kv & 0x0f, `${path}.${i}.value`, i, depth + 1);
					}
				}
				return;
			}
			case 12:
				fields.push({ path, index, type: "struct" });
				struct(path, depth + 1);
				return;
			default:
				throw new Error("type");
		}
	};
	const struct = (prefix: string, depth: number): void => {
		let lastId = 0;
		for (;;) {
			if (p >= bytes.length) throw new Error("eof");
			const head = bytes[p++];
			if (head === 0) return;
			const delta = head >> 4;
			const type = head & 0x0f;
			let fid: number;
			if (delta === 0) {
				const raw = varint();
				fid = Number((raw >> 1n) ^ -(raw & 1n));
			} else fid = lastId + delta;
			lastId = fid;
			skip(type, prefix ? `${prefix}.${fid}` : `${fid}`, fid, depth);
		}
	};
	try {
		struct("", 0);
		if (p !== bytes.length || !fields.length) return undefined;
		return fields;
	} catch {
		return undefined;
	}
}

/** Generic Protobuf wire walk; returns fields or undefined. */
function describeProtobuf(bytes: Buffer): BackupBlobField[] | undefined {
	const fields: BackupBlobField[] = [];
	let p = 0;
	const varint = (): bigint => {
		let result = 0n;
		let shift = 0n;
		for (;;) {
			if (p >= bytes.length || shift > 70n) throw new Error("varint");
			const b = bytes[p++];
			result |= BigInt(b & 0x7f) << shift;
			if (!(b & 0x80)) return result;
			shift += 7n;
		}
	};
	try {
		while (p < bytes.length) {
			const tag = varint();
			const fid = Number(tag >> 3n);
			const wire = Number(tag & 7n);
			if (fid <= 0 || fid > 536_870_911) return undefined;
			if (wire === 0) {
				varint();
				fields.push({ path: `${fid}`, index: fid, type: "varint" });
			} else if (wire === 1) {
				if (p + 8 > bytes.length) return undefined;
				p += 8;
				fields.push({ path: `${fid}`, index: fid, type: "fixed64", length: 8 });
			} else if (wire === 2) {
				const len = Number(varint());
				if (len < 0 || p + len > bytes.length) return undefined;
				p += len;
				fields.push({ path: `${fid}`, index: fid, type: "length-delimited", length: len });
			} else if (wire === 5) {
				if (p + 4 > bytes.length) return undefined;
				p += 4;
				fields.push({ path: `${fid}`, index: fid, type: "fixed32", length: 4 });
			} else return undefined;
		}
		return fields.length ? fields : undefined;
	} catch {
		return undefined;
	}
}

function tryBase64(text: string): Buffer | undefined {
	const compact = text.replace(/\s+/g, "");
	if (compact.length < 4 || compact.length % 4 !== 0) return undefined;
	if (!/^[A-Za-z0-9+/]+={0,2}$/.test(compact)) return undefined;
	const decoded = Buffer.from(compact, "base64");
	// Reject strings that merely look like base64 (e.g. a binary string
	// that happens to use only base64 characters) by requiring the
	// canonical re-encoding to match.
	return decoded.toString("base64") === compact ? decoded : undefined;
}

function inspectBytes(bytes: Buffer, base64: boolean): BackupBlobInspection {
	const fingerprint = crypto.createHash("sha256").update(bytes).digest("hex").slice(0, 16);
	const head = { byteLength: bytes.length, fingerprint };
	try {
		const value = decodeBackupMessagePack(bytes);
		const kind = classifyBackupBlob(value);
		const fields: BackupBlobField[] = [];
		const unknownFields: string[] = [];
		if (Array.isArray(value)) {
			value.forEach((item, i) => describeValue(item, kind, `${i}`, i, fields, unknownFields, 0));
		} else {
			describeValue(value, kind, "0", 0, fields, unknownFields, 0);
		}
		return {
			...head,
			format: base64 ? "base64-messagepack" : "messagepack",
			kind,
			...(Array.isArray(value) && isInt(value[0]) ? { version: Number(value[0]) } : {}),
			fields,
			unknownFields,
		};
	} catch {
		/* fall through to other encodings */
	}
	const text = bytes.toString("utf8").trim();
	if (text.startsWith("{") || text.startsWith("[")) {
		try {
			const value = JSON.parse(text) as unknown;
			const fields: BackupBlobField[] = [];
			if (Array.isArray(value))
				value.forEach((item, i) => describeJson(item, `${i}`, i, fields, 0));
			else describeJson(value, "0", 0, fields, 0);
			return {
				...head,
				format: base64 ? "base64-json" : "json",
				kind: "unknown",
				fields,
				unknownFields: fields.filter((f) => !f.path.includes(".")).map((f) => f.path),
			};
		} catch {
			/* fall through */
		}
	}
	const thrift = describeThriftCompact(bytes);
	if (thrift) {
		return {
			...head,
			format: "thrift-compact",
			kind: "unknown",
			fields: thrift,
			unknownFields: thrift.map((f) => f.path),
		};
	}
	const protobuf = describeProtobuf(bytes);
	if (protobuf) {
		return {
			...head,
			format: "protobuf",
			kind: "unknown",
			fields: protobuf,
			unknownFields: protobuf.map((f) => f.path),
		};
	}
	return {
		...head,
		format: "unknown",
		kind: "unknown",
		fields: [],
		unknownFields: [],
		error: "not MessagePack, JSON, Thrift Compact, or Protobuf wire data",
	};
}

/**
 * Identify a backup blob's encoding and describe its fields.
 * Accepts raw bytes, a Thrift binary string, or base64 text.
 * The result never contains blob values.
 */
export function inspectBackupBlob(input: Uint8Array | string): BackupBlobInspection {
	if (typeof input !== "string") return inspectBytes(Buffer.from(input), false);
	const asBase64 = tryBase64(input);
	if (asBase64) {
		const inspected = inspectBytes(asBase64, true);
		if (inspected.format !== "unknown") return inspected;
	}
	// Thrift binary fields surface as latin1 ("binary") strings.
	return inspectBytes(Buffer.from(input, "binary"), false);
}

/** Normalise a blob field (bytes, binary string, or base64) to bytes. */
export function backupBlobBytes(input: Uint8Array | string): Buffer {
	if (typeof input !== "string") return Buffer.from(input);
	const asBase64 = tryBase64(input);
	if (asBase64 && inspectBytes(asBase64, true).format !== "unknown") return asBase64;
	return Buffer.from(input, "binary");
}
