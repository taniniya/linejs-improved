import crypto from "node:crypto";
import { Buffer } from "node:buffer";
import type { KeyObject } from "node:crypto";

/** Minimal MessagePack values used by the LINE key backup formats. */
export type BackupValue = null | boolean | number | bigint | string | Buffer | BackupValue[];

/** Strict encoder for the subset of MessagePack used by backup blobs. */
export function encodeBackupMessagePack(value: BackupValue): Buffer {
	const out: Buffer[] = [];
	const u = (n: number, bytes: number) => {
		const b = Buffer.alloc(bytes);
		if (bytes === 2) b.writeUInt16BE(n);
		else if (bytes === 4) b.writeUInt32BE(n);
		else b.writeBigUInt64BE(BigInt(n));
		return b;
	};
	const enc = (v: BackupValue): void => {
		if (v === null) {
			out.push(Buffer.from([0xc0]));
			return;
		}
		if (typeof v === "boolean") {
			out.push(Buffer.from([v ? 0xc3 : 0xc2]));
			return;
		}
		if (typeof v === "number" || typeof v === "bigint") {
			const n = BigInt(v);
			if (n >= 0n && n <= 0x7fn) out.push(Buffer.from([Number(n)]));
			else if (n < 0n && n >= -32n) out.push(Buffer.from([Number(256n + n)]));
			else if (n >= 0n && n <= 0xffn) out.push(Buffer.from([0xcc, Number(n)]));
			else if (n >= 0n && n <= 0xffffn)
				out.push(Buffer.concat([Buffer.from([0xcd]), u(Number(n), 2)]));
			else if (n >= 0n && n <= 0xffffffffn)
				out.push(Buffer.concat([Buffer.from([0xce]), u(Number(n), 4)]));
			else if (n >= 0n && n <= 0xffffffffffffffffn) {
				const b = Buffer.alloc(9);
				b[0] = 0xcf;
				b.writeBigUInt64BE(n, 1);
				out.push(b);
			} else if (n >= -128n && n <= 127n) {
				const b = Buffer.alloc(2);
				b[0] = 0xd0;
				b.writeInt8(Number(n), 1);
				out.push(b);
			} else if (n >= -32768n && n <= 32767n) {
				const b = Buffer.alloc(3);
				b[0] = 0xd1;
				b.writeInt16BE(Number(n), 1);
				out.push(b);
			} else if (n >= -2147483648n && n <= 2147483647n) {
				const b = Buffer.alloc(5);
				b[0] = 0xd2;
				b.writeInt32BE(Number(n), 1);
				out.push(b);
			} else if (n >= -0x8000000000000000n && n <= 0x7fffffffffffffffn) {
				const b = Buffer.alloc(9);
				b[0] = 0xd3;
				b.writeBigInt64BE(n, 1);
				out.push(b);
			} else throw new RangeError("MessagePack integer is outside int64/uint64");
			return;
		}
		if (typeof v === "string") {
			const b = Buffer.from(v);
			const h =
				b.length < 32
					? Buffer.from([0xa0 | b.length])
					: b.length <= 255
						? Buffer.from([0xd9, b.length])
						: b.length <= 65535
							? Buffer.concat([Buffer.from([0xda]), u(b.length, 2)])
							: Buffer.concat([Buffer.from([0xdb]), u(b.length, 4)]);
			out.push(h, b);
			return;
		}
		if (Buffer.isBuffer(v)) {
			const h =
				v.length <= 255
					? Buffer.from([0xc4, v.length])
					: v.length <= 65535
						? Buffer.concat([Buffer.from([0xc5]), u(v.length, 2)])
						: Buffer.concat([Buffer.from([0xc6]), u(v.length, 4)]);
			out.push(h, v);
			return;
		}
		if (Array.isArray(v)) {
			const h =
				v.length < 16
					? Buffer.from([0x90 | v.length])
					: v.length <= 65535
						? Buffer.concat([Buffer.from([0xdc]), u(v.length, 2)])
						: Buffer.concat([Buffer.from([0xdd]), u(v.length, 4)]);
			out.push(h);
			for (const item of v) enc(item);
			return;
		}
		throw new TypeError("Unsupported MessagePack value");
	};
	enc(value);
	return Buffer.concat(out);
}

/** Strict decoder; rejects unsupported types, truncation, and trailing bytes. */
export function decodeBackupMessagePack(input: Uint8Array): BackupValue {
	const b = Buffer.from(input);
	let p = 0;
	const need = (n: number) => {
		if (n < 0 || p + n > b.length) throw new Error("Truncated MessagePack backup blob");
	};
	const take = (n: number) => {
		need(n);
		const x = b.subarray(p, p + n);
		p += n;
		return x;
	};
	const read = (depth = 0): BackupValue => {
		if (depth > 64) throw new Error("MessagePack nesting limit exceeded");
		const c = take(1)[0];
		if (c <= 0x7f) return c;
		if (c >= 0xe0) return c - 256;
		if ((c & 0xe0) === 0xa0) return take(c & 31).toString();
		if ((c & 0xf0) === 0x90) {
			const a: BackupValue[] = [];
			for (let i = 0; i < (c & 15); i++) a.push(read(depth + 1));
			return a;
		}
		let n: number;
		let a: BackupValue[];
		switch (c) {
			case 0xc0:
				return null;
			case 0xc2:
				return false;
			case 0xc3:
				return true;
			case 0xcc:
				return take(1)[0];
			case 0xcd:
				return take(2).readUInt16BE();
			case 0xce:
				return take(4).readUInt32BE();
			case 0xcf:
				return take(8).readBigUInt64BE();
			case 0xd0:
				return take(1).readInt8();
			case 0xd1:
				return take(2).readInt16BE();
			case 0xd2:
				return take(4).readInt32BE();
			case 0xd3:
				return take(8).readBigInt64BE();
			case 0xc4:
				n = take(1)[0];
				return Buffer.from(take(n));
			case 0xc5:
				n = take(2).readUInt16BE();
				return Buffer.from(take(n));
			case 0xc6:
				n = take(4).readUInt32BE();
				return Buffer.from(take(n));
			case 0xd9:
				n = take(1)[0];
				return take(n).toString("utf8");
			case 0xda:
				n = take(2).readUInt16BE();
				return take(n).toString("utf8");
			case 0xdb:
				n = take(4).readUInt32BE();
				return take(n).toString("utf8");
			case 0xdc:
				n = take(2).readUInt16BE();
				a = [];
				for (let i = 0; i < n; i++) a.push(read(depth + 1));
				return a;
			case 0xdd:
				n = take(4).readUInt32BE();
				a = [];
				for (let i = 0; i < n; i++) a.push(read(depth + 1));
				return a;
			default:
				throw new Error(`Unsupported MessagePack code 0x${c.toString(16)}`);
		}
	};
	const value = read();
	if (p !== b.length) throw new Error("Trailing bytes after MessagePack backup blob");
	return value;
}

export interface BackupEntry {
	metadata: BackupValue[];
	value: string | Uint8Array;
}
export interface V1BackupInput {
	mid: string;
	pin: string;
	timestamp: number | bigint;
	entries: readonly BackupEntry[];
	sgxPublicKeys: readonly (Uint8Array | string | KeyObject)[];
}
export interface V1BackupResult {
	header: Buffer;
	payload: Buffer;
	headerHash: Buffer;
	payloadHash: Buffer;
	seed: Buffer;
}
export interface SgxWrap {
	ephemeralPublicKey: Buffer;
	wraps: BackupValue[];
}
const hash = (b: Uint8Array) => crypto.createHash("sha256").update(b).digest();
function hkdf(ikm: Uint8Array, salt: Uint8Array | undefined, info: string, n: number): Buffer {
	return Buffer.from(crypto.hkdfSync("sha256", ikm, salt ?? Buffer.alloc(0), Buffer.from(info), n));
}
function aesGcmEncrypt(key: Uint8Array, nonce: Uint8Array, ad: Uint8Array, pt: Uint8Array): Buffer {
	const c = crypto.createCipheriv("aes-128-gcm", key, nonce);
	c.setAAD(ad);
	return Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]);
}
function aesGcmDecrypt(key: Uint8Array, nonce: Uint8Array, ad: Uint8Array, ct: Uint8Array): Buffer {
	if (ct.length < 16) throw new Error("AES-GCM ciphertext is shorter than its tag");
	const d = crypto.createDecipheriv("aes-128-gcm", key, nonce);
	d.setAAD(ad);
	d.setAuthTag(ct.subarray(-16));
	return Buffer.concat([d.update(ct.subarray(0, -16)), d.final()]);
}
function aesCtr(key: Uint8Array, iv: Uint8Array, data: Uint8Array, encrypt = true): Buffer {
	const x = encrypt
		? crypto.createCipheriv("aes-128-ctr", key, iv)
		: crypto.createDecipheriv("aes-128-ctr", key, iv);
	return Buffer.concat([x.update(data), x.final()]);
}
function be64(v: number | bigint) {
	const b = Buffer.alloc(8);
	b.writeBigInt64BE(BigInt(v));
	return b;
}
/** Accept raw points, SPKI keys, certificates, and public KeyObjects. Certificate chain verification is not performed; callers must supply trusted certificates/keys. */
function p256Public(raw: Uint8Array | string | KeyObject): Buffer {
	const pem = typeof raw === "string" && raw.includes("BEGIN");
	if (typeof raw === "string" && !pem) {
		try {
			raw = Buffer.from(raw, "base64");
		} catch {
			throw new Error("Invalid SGX public key string");
		}
	}
	const b = raw instanceof Uint8Array ? Buffer.from(raw) : undefined;
	if (b && !pem && b.length === 64) return Buffer.concat([Buffer.from([4]), b]);
	if (b && !pem && b.length === 65 && b[0] === 4) return b;
	try {
		let k: KeyObject;
		if (raw instanceof crypto.KeyObject) k = raw;
		else if (typeof raw === "string" && pem) {
			try {
				k = new crypto.X509Certificate(raw).publicKey;
			} catch {
				k = crypto.createPublicKey(raw);
			}
		} else if (typeof raw === "string") k = crypto.createPublicKey(raw);
		else {
			try {
				k = new crypto.X509Certificate(b!).publicKey;
			} catch {
				k = crypto.createPublicKey({ key: b!, format: "der", type: "spki" });
			}
		}
		const jwk = k.export({ format: "jwk" });
		if (jwk.crv !== "P-256" || !jwk.x || !jwk.y) throw 0;
		return Buffer.concat([
			Buffer.from([4]),
			Buffer.from(jwk.x, "base64url"),
			Buffer.from(jwk.y, "base64url"),
		]);
	} catch {
		throw new Error(
			"SGX key must be a P-256 raw point, SPKI key, X.509 certificate, or public KeyObject; certificate chain verification is not performed, so callers must supply trusted certificates/keys",
		);
	}
}
function ecdhPair() {
	const e = crypto.createECDH("prime256v1");
	e.generateKeys();
	return { e, publicKey: Buffer.from(e.getPublicKey(undefined, "uncompressed")) };
}
function wrapSgx(
	plaintext: Uint8Array,
	keys: readonly (Uint8Array | string | KeyObject)[],
	info: string,
): SgxWrap {
	if (!keys.length) throw new Error("At least one trusted SGX public key is required");
	const { e, publicKey } = ecdhPair();
	const wraps = keys.map((k) => {
		const peer = p256Public(k);
		const shared = e.computeSecret(peer);
		const m = hkdf(shared, undefined, info, 32);
		const encrypted = aesCtr(m.subarray(0, 16), m.subarray(16), plaintext);
		return [peer.subarray(1), encrypted] as BackupValue;
	});
	return { ephemeralPublicKey: publicKey.subarray(1), wraps };
}
function unwrapSgx(
	wrap: BackupValue,
	ephemeral: Uint8Array,
	privateKey: KeyObject | Uint8Array | string,
	info: string,
): Buffer {
	if (
		!Array.isArray(wrap) ||
		wrap.length !== 2 ||
		!Buffer.isBuffer(wrap[0]) ||
		!Buffer.isBuffer(wrap[1])
	)
		throw new Error("Invalid SGX wrapping entry");
	const e = crypto.createECDH("prime256v1");
	try {
		if (privateKey instanceof Uint8Array) e.setPrivateKey(privateKey);
		else {
			const key =
				privateKey instanceof crypto.KeyObject ? privateKey : crypto.createPrivateKey(privateKey);
			const jwk = key.export({ format: "jwk" });
			if (!jwk.d) throw 0;
			e.setPrivateKey(Buffer.from(jwk.d, "base64url"));
		}
	} catch {
		throw new Error("SGX private key must be P-256");
	}
	const shared = e.computeSecret(Buffer.concat([Buffer.from([4]), Buffer.from(ephemeral)]));
	const m = hkdf(shared, undefined, info, 32);
	return aesCtr(m.subarray(0, 16), m.subarray(16), wrap[1]);
}
function arr(v: BackupValue, label: string): BackupValue[] {
	if (!Array.isArray(v)) throw new Error(`${label} must be an array`);
	return v;
}
function bin(v: BackupValue, label: string, n?: number): Buffer {
	if (!Buffer.isBuffer(v)) throw new Error(`${label} must be binary`);
	if (n !== undefined && v.length !== n) throw new Error(`${label} must be ${n} bytes`);
	return v;
}
function number(v: BackupValue, label: string): number | bigint {
	if (typeof v !== "number" && typeof v !== "bigint")
		throw new Error(`${label} must be an integer`);
	return v;
}

/** Argon2id as specified by LINE. Requires Node with crypto.argon2 support. */
export async function deriveBackupFactorHash(
	secret: string,
	mid: string,
	associatedData: string,
): Promise<Buffer> {
	const argon2 = (
		crypto as unknown as {
			argon2?: (
				algorithm: string,
				params: Record<string, unknown>,
				cb: (err: Error | null, key: Buffer) => void,
			) => void;
		}
	).argon2;
	if (!argon2)
		throw new Error(
			"This Node.js build does not provide crypto.argon2; key backup factor derivation is unavailable",
		);
	return await new Promise((resolve, reject) =>
		argon2(
			"argon2id",
			{
				message: Buffer.from(secret),
				nonce: Buffer.from(mid),
				parallelism: 4,
				tagLength: 16,
				memory: 131072,
				passes: 4,
				version: 0x13,
				associatedData: Buffer.from(associatedData),
			},
			(err, key) => (err ? reject(err) : resolve(Buffer.from(key))),
		),
	);
}

/** Build a V1 payload and header. The returned seed is sensitive and intended for restore-claim workflows. */
export async function createV1KeyBackup(input: V1BackupInput): Promise<V1BackupResult> {
	if (!input.entries.length) throw new Error("V1 backup requires at least one entry");
	const pinHash = await deriveBackupFactorHash(input.pin, input.mid, "ARGON2_PIN");
	try {
		const seed = crypto.randomBytes(16);
		const metadata = input.entries.map((e) => e.metadata);
		const values = input.entries.map((e) =>
			typeof e.value === "string" ? e.value : Buffer.from(e.value),
		);
		const meta = encodeBackupMessagePack(metadata);
		const packed = encodeBackupMessagePack(values);
		const pm = hkdf(seed, undefined, "BACKUP_SEED", 28);
		const payload = encodeBackupMessagePack([
			1,
			metadata,
			aesGcmEncrypt(pm.subarray(0, 16), pm.subarray(16), meta, packed),
		]);
		const ts = be64(input.timestamp);
		const ph = hash(payload);
		const hm = hkdf(pinHash, Buffer.from(input.mid), "BACKUP_PIN", 28);
		const shared = aesGcmEncrypt(
			hm.subarray(0, 16),
			hm.subarray(16),
			Buffer.concat([ts, ph]),
			seed,
		);
		const wrapped = wrapSgx(shared, input.sgxPublicKeys, "BACKUP_SHARED");
		const header = encodeBackupMessagePack([
			2,
			input.timestamp,
			wrapped.ephemeralPublicKey,
			wrapped.wraps,
			ph,
		]);
		return { header, payload, headerHash: hash(header), payloadHash: ph, seed };
	} finally {
		pinHash.fill(0);
	}
}
/** Local SGX/server simulation helper. Not part of normal client restore flow. */
export function unwrapV1HeaderWithSgxPrivateKey(
	headerBytes: Uint8Array,
	privateKey: KeyObject | Uint8Array | string,
): Buffer {
	const h = arr(decodeBackupMessagePack(headerBytes), "header");
	if (h[0] !== 2) throw new Error("Expected V1 backup header");
	const ep = bin(h[2], "ephemeral public key", 64);
	const wraps = arr(h[3], "wrappings");
	if (!wraps.length) throw new Error("Header has no SGX wrapping");
	return unwrapSgx(wraps[0], ep, privateKey, "BACKUP_SHARED");
}
/** Decrypt a V1 payload with its 16-byte backup seed. */
export function decryptV1Payload(
	payloadBytes: Uint8Array,
	seed: Uint8Array,
): { metadata: BackupValue[][]; values: BackupValue[] } {
	const p = arr(decodeBackupMessagePack(payloadBytes), "payload");
	if (p[0] !== 1) throw new Error("Expected V1 backup payload");
	const metadata = arr(p[1], "metadata") as BackupValue[][];
	const ct = bin(p[2], "payload ciphertext");
	const key = hkdf(seed, undefined, "BACKUP_SEED", 28);
	const packed = aesGcmDecrypt(
		key.subarray(0, 16),
		key.subarray(16),
		encodeBackupMessagePack(metadata),
		ct,
	);
	const values = arr(decodeBackupMessagePack(packed), "payload entries");
	if (values.length !== metadata.length)
		throw new Error("V1 payload metadata/value count mismatch");
	return { metadata, values };
}

/** Decrypt the V1 payload seed using the server-returned 32-byte shared value. */
export async function decryptV1HeaderSeedWithShared(
	headerBytes: Uint8Array,
	payloadBytes: Uint8Array,
	pin: string,
	mid: string,
	shared32: Uint8Array,
): Promise<Buffer> {
	const h = arr(decodeBackupMessagePack(headerBytes), "header");
	if (h[0] !== 2) throw new Error("Expected V1 backup header");
	const ts = number(h[1], "timestamp");
	const expected = bin(h[4], "payload hash", 32);
	if (!hash(payloadBytes).equals(expected)) throw new Error("V1 payload hash mismatch");
	if (shared32.length !== 32) throw new Error("Unwrapped V1 shared value must be 32 bytes");
	const pinHash = await deriveBackupFactorHash(pin, mid, "ARGON2_PIN");
	const k = hkdf(pinHash, Buffer.from(mid), "BACKUP_PIN", 28);
	return aesGcmDecrypt(
		k.subarray(0, 16),
		k.subarray(16),
		Buffer.concat([be64(ts), expected]),
		shared32,
	);
}

/** Create the V1 restore claim; retain `seed` for recovery key decryption. */
export async function createV1RestoreClaim(input: {
	mid: string;
	timestamp: number | bigint;
	pin?: string;
	pinHash?: Uint8Array;
	sgxPublicKeys: readonly (Uint8Array | string | KeyObject)[];
}): Promise<{ claim: Buffer; seed: Buffer }> {
	if ((input.pin === undefined) === (input.pinHash === undefined))
		throw new Error("Provide exactly one of pin or pinHash");
	const pinHash = input.pinHash
		? Buffer.from(input.pinHash)
		: await deriveBackupFactorHash(input.pin!, input.mid, "ARGON2_PIN");
	if (pinHash.length !== 16) {
		pinHash.fill(0);
		throw new Error("V1 PIN hash must be 16 bytes");
	}
	try {
		const seed = crypto.randomBytes(16);
		const w = wrapSgx(seed, input.sgxPublicKeys, "CLAIM_SHARED");
		const k = hkdf(seed, Buffer.from(input.mid), "CLAIM_SEED", 28);
		const tail = aesGcmEncrypt(k.subarray(0, 16), k.subarray(16), be64(input.timestamp), pinHash);
		return {
			claim: encodeBackupMessagePack([2, input.timestamp, w.ephemeralPublicKey, w.wraps, tail]),
			seed,
		};
	} finally {
		pinHash.fill(0);
	}
}
/** Local SGX/server simulation helper for V1 claims. */
export function unwrapV1ClaimWithSgxPrivateKey(
	claimBytes: Uint8Array,
	privateKey: KeyObject | Uint8Array | string,
): Buffer {
	const c = arr(decodeBackupMessagePack(claimBytes), "claim");
	if (c[0] !== 2) throw new Error("Expected V1 restore claim");
	return unwrapSgx(
		arr(c[3], "wrappings")[0],
		bin(c[2], "ephemeral public key", 64),
		privateKey,
		"CLAIM_SHARED",
	);
}
/** Decrypt the 16-byte PIN factor hash carried by a V1 restore claim. */
export function decryptV1ClaimPinHash(
	claimBytes: Uint8Array,
	claimSeed: Uint8Array,
	mid: string,
): Buffer {
	const c = arr(decodeBackupMessagePack(claimBytes), "claim");
	if (c[0] !== 2) throw new Error("Expected V1 restore claim");
	const timestamp = number(c[1], "claim timestamp");
	const k = hkdf(claimSeed, Buffer.from(mid), "CLAIM_SEED", 28);
	const pinHash = aesGcmDecrypt(
		k.subarray(0, 16),
		k.subarray(16),
		be64(timestamp),
		bin(c[4], "claim tail", 32),
	);
	if (pinHash.length !== 16) throw new Error("V1 claim PIN hash must be 16 bytes");
	return pinHash;
}
/** Decrypt a V1 recovery key (format [1, bin16]) into the backup payload seed. */
export function decryptV1RecoveryKey(recoveryKey: Uint8Array, claimSeed: Uint8Array): Buffer {
	const a = arr(decodeBackupMessagePack(recoveryKey), "recovery key");
	if (a[0] !== 1) throw new Error("Expected V1 recovery key");
	const m = hkdf(claimSeed, undefined, "RESTORE_SEED", 32);
	return aesCtr(m.subarray(0, 16), m.subarray(16), bin(a[1], "encrypted seed", 16), false);
}
/** Build a V1 migration recovery key from an input seed and the newly generated payload seed. */
export function createV1MigrationRecoveryKey(
	inputSeed: Uint8Array,
	payloadSeed: Uint8Array,
): Buffer {
	if (payloadSeed.length !== 16) throw new Error("V1 payload seed must be 16 bytes");
	const m = hkdf(inputSeed, undefined, "RESTORE_SEED", 32);
	return encodeBackupMessagePack([1, aesCtr(m.subarray(0, 16), m.subarray(16), payloadSeed)]);
}

export type LifetimePayloadContent =
	| {
			type: 1;
			contentTimestamp: number | bigint;
			masterKeyTimestamp: number | bigint;
			privateKey: Uint8Array;
			publicKey: Uint8Array;
	  }
	| {
			type: 2;
			contentTimestamp: number | bigint;
			masterKeyTimestamp: number | bigint;
			ifsKey: Uint8Array;
	  };
function le16(n: number) {
	const b = Buffer.alloc(2);
	b.writeUInt16LE(n);
	return b;
}
function le64(n: number | bigint) {
	const b = Buffer.alloc(8);
	b.writeBigInt64LE(BigInt(n));
	return b;
}
function x25519Public(privateKey: Uint8Array): Buffer {
	const raw = Buffer.from(privateKey);
	if (raw.length !== 32) throw new Error("X25519 private key must be 32 bytes");
	const der = Buffer.concat([Buffer.from("302e020100300506032b656e04220420", "hex"), raw]);
	const key = crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
	return Buffer.from(crypto.createPublicKey(key).export({ format: "der", type: "spki" })).subarray(
		-32,
	);
}
/** Encrypt one Lifetime V2 payload item. Timestamp order is inferred: content then master key. */
export function createLifetimeV2Payload(
	masterKey: Uint8Array,
	content: LifetimePayloadContent,
): Buffer {
	if (masterKey.length !== 16) throw new Error("Lifetime master key must be 16 bytes");
	const salt = crypto.randomBytes(16);
	let ad = Buffer.concat([
		le16(2),
		le16(content.type),
		le64(content.contentTimestamp),
		le64(content.masterKeyTimestamp),
	]);
	let plaintext: Uint8Array;
	let pub: Buffer | undefined;
	if (content.type === 1) {
		if (content.privateKey.length !== 32 || content.publicKey.length !== 32)
			throw new Error("LetterSealing private/public keys must be 32 bytes");
		pub = Buffer.from(content.publicKey);
		if (!x25519Public(content.privateKey).equals(pub))
			throw new Error("LetterSealing public key does not match its private key");
		plaintext = content.privateKey;
		ad = Buffer.concat([ad, pub]);
	} else {
		if (content.ifsKey.length !== 32) throw new Error("InitialFullSync key must be 32 bytes");
		plaintext = content.ifsKey;
	}
	const m = hkdf(masterKey, salt, "V2_PAYLOAD_MASTER", 28);
	const ct = aesGcmEncrypt(m.subarray(0, 16), m.subarray(16), ad, plaintext);
	return content.type === 1
		? encodeBackupMessagePack([
				2,
				1,
				content.contentTimestamp,
				content.masterKeyTimestamp,
				salt,
				pub!,
				ct,
			])
		: encodeBackupMessagePack([
				2,
				2,
				content.contentTimestamp,
				content.masterKeyTimestamp,
				salt,
				ct,
			]);
}
/** Decrypt and validate one Lifetime V2 payload item. Timestamp order is inferred: content then master key. */
export function decryptLifetimeV2Payload(
	blob: Uint8Array,
	masterKey: Uint8Array,
): LifetimePayloadContent {
	const a = arr(decodeBackupMessagePack(blob), "Lifetime payload");
	if (a[0] !== 2) throw new Error("Expected Lifetime V2 payload");
	const type = number(a[1], "content type");
	if (type !== 1 && type !== 2) throw new Error("Unsupported Lifetime payload content type");
	const contentTimestamp = number(a[2], "content timestamp");
	const masterKeyTimestamp = number(a[3], "master key timestamp");
	const salt = bin(a[4], "payload salt", 16);
	const adBase = Buffer.concat([
		le16(2),
		le16(type),
		le64(contentTimestamp),
		le64(masterKeyTimestamp),
	]);
	const m = hkdf(masterKey, salt, "V2_PAYLOAD_MASTER", 28);
	if (type === 1) {
		const publicKey = bin(a[5], "LetterSealing public key", 32);
		const privateKey = aesGcmDecrypt(
			m.subarray(0, 16),
			m.subarray(16),
			Buffer.concat([adBase, publicKey]),
			bin(a[6], "payload ciphertext"),
		);
		if (privateKey.length !== 32) throw new Error("LetterSealing private key must be 32 bytes");
		if (!x25519Public(privateKey).equals(publicKey))
			throw new Error("LetterSealing public key does not match its private key");
		return { type: 1, contentTimestamp, masterKeyTimestamp, privateKey, publicKey };
	}
	const ifsKey = aesGcmDecrypt(
		m.subarray(0, 16),
		m.subarray(16),
		adBase,
		bin(a[5], "payload ciphertext"),
	);
	if (ifsKey.length !== 32) throw new Error("InitialFullSync key must be 32 bytes");
	return { type: 2, contentTimestamp, masterKeyTimestamp, ifsKey };
}

export interface LifetimeFactor {
	type: 1 | 2;
	hash16: Uint8Array;
}
export interface LifetimeV3Input {
	mid: string;
	timestamp: number | bigint;
	masterKeyTimestamp: number | bigint;
	masterKey: Uint8Array;
	factors: readonly LifetimeFactor[];
	sgxPublicKeys: readonly (Uint8Array | string | KeyObject)[];
}
/** Create a Lifetime V3 header. The two timestamp positions follow the inferred header order. */
export function createLifetimeV3Header(input: LifetimeV3Input): { header: Buffer; seed: Buffer } {
	if (input.masterKey.length !== 16) throw new Error("Lifetime master key must be 16 bytes");
	if (Buffer.byteLength(input.mid) !== 33) throw new Error("Lifetime mid must encode to 33 bytes");
	if (!input.factors.length) throw new Error("At least one Lifetime secret factor is required");
	const seed = crypto.randomBytes(16);
	const w = wrapSgx(seed, input.sgxPublicKeys, "V2_HEADER_SHARED");
	const slots = input.factors.map((f, i) => {
		if (f.hash16.length !== 16) throw new Error("Lifetime factor hash must be 16 bytes");
		if (f.type !== 1 && f.type !== 2) throw new Error("Lifetime factor type must be 1 or 2");
		const mid = Buffer.from(input.mid);
		const ad = Buffer.concat([
			le16(3),
			mid,
			le64(input.timestamp),
			le64(input.masterKeyTimestamp),
			w.ephemeralPublicKey,
			le16(f.type),
		]);
		const fk = hkdf(f.hash16, mid, "V2_HEADER_FACTOR", 28);
		const inner = aesGcmEncrypt(fk.subarray(0, 16), fk.subarray(16), ad, input.masterKey);
		const sk = hkdf(seed, le64(i), "V2_HEADER_SLOT", 32);
		return [f.type, aesCtr(sk.subarray(0, 16), sk.subarray(16), inner)] as BackupValue;
	});
	return {
		header: encodeBackupMessagePack([
			3,
			Buffer.from(input.mid),
			input.timestamp,
			input.masterKeyTimestamp,
			w.ephemeralPublicKey,
			w.wraps,
			slots,
		]),
		seed,
	};
}
/** Local SGX/server simulation helper for a Lifetime V3 header. */
export function unwrapLifetimeV3HeaderWithSgxPrivateKey(
	headerBytes: Uint8Array,
	privateKey: KeyObject | Uint8Array | string,
): Buffer {
	const h = arr(decodeBackupMessagePack(headerBytes), "Lifetime header");
	if (h[0] !== 3) throw new Error("Expected Lifetime V3 header");
	return unwrapSgx(
		arr(h[5], "wrappings")[0],
		bin(h[4], "ephemeral public key", 64),
		privateKey,
		"V2_HEADER_SHARED",
	);
}
/** Decrypt a Lifetime V3 header slot using a factor hash and SGX-unwrapped seed. */
export function decryptLifetimeV3HeaderSlot(
	headerBytes: Uint8Array,
	seed: Uint8Array,
	index: number,
	factorHash: Uint8Array,
): Buffer {
	const h = arr(decodeBackupMessagePack(headerBytes), "Lifetime header");
	if (h[0] !== 3) throw new Error("Expected Lifetime V3 header");
	const mid = bin(h[1], "mid", 33);
	const ts = number(h[2], "header timestamp");
	const mts = number(h[3], "master key timestamp");
	const ep = bin(h[4], "ephemeral public key", 64);
	const slots = arr(h[6], "factor slots");
	const slot = arr(slots[index], "factor slot");
	const type = number(slot[0], "factor type");
	if (type !== 1 && type !== 2) throw new Error("Unsupported factor type");
	if (factorHash.length !== 16) throw new Error("Factor hash must be 16 bytes");
	const sk = hkdf(seed, le64(index), "V2_HEADER_SLOT", 32);
	const inner = aesCtr(sk.subarray(0, 16), sk.subarray(16), bin(slot[1], "slot ciphertext"), false);
	const ad = Buffer.concat([le16(3), mid, le64(ts), le64(mts), ep, le16(type)]);
	const fk = hkdf(factorHash, mid, "V2_HEADER_FACTOR", 28);
	return aesGcmDecrypt(fk.subarray(0, 16), fk.subarray(16), ad, inner);
}

/** Create a Lifetime V3 restore claim; retain the returned seed for V2 recovery-key decryption. */
export function createLifetimeV3RestoreClaim(input: {
	mid: string;
	timestamp: number | bigint;
	factorType: 1 | 2;
	factorHash: Uint8Array;
	sgxPublicKeys: readonly (Uint8Array | string | KeyObject)[];
}): { claim: Buffer; seed: Buffer } {
	if (Buffer.byteLength(input.mid) !== 33) throw new Error("Lifetime mid must encode to 33 bytes");
	if (input.factorHash.length !== 16) throw new Error("Factor hash must be 16 bytes");
	const seed = crypto.randomBytes(16);
	const w = wrapSgx(seed, input.sgxPublicKeys, "V2_CLAIM_SHARED");
	const mid = Buffer.from(input.mid);
	const ad = Buffer.concat([
		le16(3),
		mid,
		le64(input.timestamp),
		w.ephemeralPublicKey,
		le16(input.factorType),
	]);
	const k = hkdf(seed, mid, "V2_CLAIM_SEED", 28);
	const tail = aesGcmEncrypt(k.subarray(0, 16), k.subarray(16), ad, input.factorHash);
	return {
		claim: encodeBackupMessagePack([
			3,
			mid,
			input.timestamp,
			w.ephemeralPublicKey,
			w.wraps,
			input.factorType,
			tail,
		]),
		seed,
	};
}
/** Local SGX/server simulation helper for a Lifetime V3 claim. */
export function unwrapLifetimeV3ClaimWithSgxPrivateKey(
	claimBytes: Uint8Array,
	privateKey: KeyObject | Uint8Array | string,
): Buffer {
	const c = arr(decodeBackupMessagePack(claimBytes), "Lifetime claim");
	if (c[0] !== 3) throw new Error("Expected Lifetime V3 claim");
	return unwrapSgx(
		arr(c[4], "wrappings")[0],
		bin(c[3], "ephemeral public key", 64),
		privateKey,
		"V2_CLAIM_SHARED",
	);
}
/** Decrypt the factor hash carried by a Lifetime V3 restore claim. */
export function decryptLifetimeV3ClaimFactorHash(
	claimBytes: Uint8Array,
	claimSeed: Uint8Array,
): Buffer {
	const c = arr(decodeBackupMessagePack(claimBytes), "Lifetime claim");
	if (c[0] !== 3) throw new Error("Expected Lifetime V3 claim");
	const mid = bin(c[1], "mid", 33);
	const timestamp = number(c[2], "claim timestamp");
	const ep = bin(c[3], "ephemeral public key", 64);
	const type = number(c[5], "factor type");
	if (type !== 1 && type !== 2) throw new Error("Unsupported factor type");
	const ad = Buffer.concat([le16(3), mid, le64(timestamp), ep, le16(type)]);
	const k = hkdf(claimSeed, mid, "V2_CLAIM_SEED", 28);
	const factorHash = aesGcmDecrypt(
		k.subarray(0, 16),
		k.subarray(16),
		ad,
		bin(c[6], "claim tail", 32),
	);
	if (factorHash.length !== 16) throw new Error("Lifetime factor hash must be 16 bytes");
	return factorHash;
}
/** Decrypt Lifetime V2 recovery key [2,timestamp,bin32] into its 16-byte master key. */
export function decryptLifetimeV2RecoveryKey(
	blob: Uint8Array,
	claimSeed: Uint8Array,
	mid: string,
): Buffer {
	const a = arr(decodeBackupMessagePack(blob), "Lifetime recovery key");
	if (a[0] !== 2) throw new Error("Expected Lifetime V2 recovery key");
	const timestamp = number(a[1], "recovery timestamp");
	const k = hkdf(claimSeed, Buffer.from(mid), "V2_RESTORE_SEED", 28);
	const master = aesGcmDecrypt(
		k.subarray(0, 16),
		k.subarray(16),
		Buffer.concat([le16(2), le64(timestamp)]),
		bin(a[2], "recovery ciphertext", 32),
	);
	if (master.length !== 16) throw new Error("Recovered Lifetime master key must be 16 bytes");
	return master;
}

/** Explicit primitives exported for callers constructing migration/recovery test vectors. */
export const keyBackupPrimitives = {
	hkdfSha256: hkdf,
	aesCtr,
	aesGcmEncrypt,
	aesGcmDecrypt,
	sha256: hash,
	encode: encodeBackupMessagePack,
	decode: decodeBackupMessagePack,
};
