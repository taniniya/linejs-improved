import { sharedKey } from "curve25519-js";
import crypto from "node:crypto";
import { Buffer } from "node:buffer";
import type { Location, Message } from "@evex-dev/linejs-types";
import nacl from "tweetnacl";
import { InternalError } from "../core/utils/error.ts";
import * as LINETypes from "@evex-dev/linejs-types";
import type { BaseClient } from "../core/mod.ts";
import { ContentType } from "../thrift/readwrite/struct.ts";
import CryptoJS from "crypto-js";
import { gcmsiv } from "@noble/ciphers/aes.js";
import type { LooseType } from "../types.ts";
import { createV1KeyBackup, deriveBackupFactorHash } from "./key_backup.ts";
import { inspectBackupBlob, type BackupBlobInspection } from "./key_backup_blob.ts";
import {
	buildLifetimeBackupRequest,
	restoreLifetimeKeyBackup as restoreLifetime,
	restoreV1KeyBackup,
	type RestoreKeyBackupOptions,
	type RestoreKeyBackupResult,
	type RestoreLifetimeOptions,
	type RestoreLifetimeResult,
} from "./key_backup_restore.ts";

export * from "./key_backup.ts";
export * from "./key_backup_blob.ts";
export * from "./key_backup_restore.ts";

/**
 * Opt-in E2EE backup setup. Registration overwrites the account's existing backup,
 * and the PIN must be the existing backup PIN. Supply trusted SGX keys or certificates;
 * certificate chain verification is the caller's job. Official-app restore remains unverified.
 * A Lifetime master key is caller-supplied only: inventing or replacing one can desync
 * the Lifetime backup.
 */
export interface E2EEKeyBackupConfig {
	pin?: string;
	sgxPublicKeys?: readonly (Buffer | Uint8Array | string | crypto.KeyObject)[];
	masterKey?: { timestamp: number; key: Uint8Array };
	autoRegisterAfterGroupKeyCreation?: boolean;
	onError?: (error: unknown) => void | Promise<void>;
}
export interface RegisterE2EEKeyBackupOptions {
	pin?: string;
	sgxPublicKeys?: readonly (Buffer | Uint8Array | string | crypto.KeyObject)[];
	masterKey?: { timestamp: number; key: Uint8Array };
	timestamp?: number;
	reason?: LINETypes.Pb1_A3;
}
export interface E2EEKeyBackupStatus {
	missingKeyIds: number[];
	hasHeaderHash: boolean;
	hasPayloadHash: boolean;
	startTimeMillis: number | bigint;
	endTimeMillis: number | bigint;
}
export type RestoreE2EEKeyBackupOptions = Omit<
	RestoreKeyBackupOptions,
	"mid" | "importKey" | "importMasterKey"
>;
export interface RestoreE2EEKeyBackupResult extends RestoreKeyBackupResult {
	/** Imported keys whose derived public key matched the server registration. */
	verifiedKeyIds: number[];
	/** Imported keys the server could not confirm (not registered or fetch failed). */
	unverifiedKeyIds: number[];
}
export interface CreateLifetimeKeyBackupOptions {
	pin?: string;
	password?: string;
	sgxPublicKeys?: readonly (Buffer | Uint8Array | string | crypto.KeyObject)[];
	masterKey?: { timestamp: number; key: Uint8Array };
	/** InitialFullSync key content, when the caller holds one. */
	ifsKey?: Uint8Array;
	timestamp?: number;
}
export type RestoreLifetimeKeyBackupOptions = Omit<
	RestoreLifetimeOptions,
	"mid" | "importKey" | "importIfsKey"
>;

interface GroupKey {
	privKey: string;
	keyId: number;
}

/**
 * Chunk size for the E2EE video tag. LINE tags videos with an HMAC over the
 * SHA-256 of each 128 KiB ciphertext chunk, concatenated, so clients can
 * verify a video while streaming it (LINE Encryption Overview v2.2, "Video
 * Encryption"). Images, audio and files are tagged over the whole ciphertext.
 */
export const MEDIA_TAG_CHUNK = 128 * 1024;

/** SHA-256 of each {@link MEDIA_TAG_CHUNK}-byte ciphertext chunk, concatenated. */
export function chunkDigests(encData: Buffer): Buffer {
	const digests: Buffer[] = [];
	for (let at = 0; at < encData.length; at += MEDIA_TAG_CHUNK) {
		digests.push(
			crypto
				.createHash("sha256")
				.update(encData.subarray(at, at + MEDIA_TAG_CHUNK))
				.digest(),
		);
	}
	return Buffer.concat(digests);
}

/** Clamps an X25519 private key in place (RFC 7748) and returns it. */
export function clampX25519(key: Buffer): Buffer {
	key[0] &= 248;
	key[31] &= 127;
	key[31] |= 64;
	return key;
}

/** Whether an X25519 private key is already clamped. */
export function isClampedX25519(key: Uint8Array): boolean {
	return (key[0] & 7) === 0 && (key[31] & 192) === 64;
}

const P25519 = (1n << 255n) - 19n;

function modP(n: bigint): bigint {
	const r = n % P25519;
	return r < 0n ? r + P25519 : r;
}

function powP(base: bigint, exp: bigint): bigint {
	let result = 1n;
	let b = modP(base);
	while (exp > 0n) {
		if (exp & 1n) result = (result * b) % P25519;
		b = (b * b) % P25519;
		exp >>= 1n;
	}
	return result;
}

function leToBigInt(bytes: Uint8Array): bigint {
	let n = 0n;
	for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]);
	return n;
}

/**
 * X25519 over all 256 bits of the scalar, without clamping: how the LINE apps
 * compute ECDH (#301). Not constant time; it is only used for group keys that
 * linejs created unclamped before #301.
 */
export function x25519Unclamped(privateKey: Uint8Array, publicKey: Uint8Array): Uint8Array {
	const k = leToBigInt(privateKey);
	const u = leToBigInt(publicKey) & ((1n << 255n) - 1n);
	const x1 = modP(u);
	let x2 = 1n;
	let z2 = 0n;
	let x3 = x1;
	let z3 = 1n;
	let swap = 0n;
	for (let t = 255n; t >= 0n; t--) {
		const bit = (k >> t) & 1n;
		swap ^= bit;
		if (swap) {
			[x2, x3] = [x3, x2];
			[z2, z3] = [z3, z2];
		}
		swap = bit;
		const a = modP(x2 + z2);
		const aa = (a * a) % P25519;
		const b = modP(x2 - z2);
		const bb = (b * b) % P25519;
		const e = modP(aa - bb);
		const c = modP(x3 + z3);
		const d = modP(x3 - z3);
		const da = (d * a) % P25519;
		const cb = (c * b) % P25519;
		x3 = modP((da + cb) ** 2n);
		z3 = modP(x1 * modP((da - cb) ** 2n));
		x2 = (aa * bb) % P25519;
		z2 = modP(e * (aa + 121665n * e));
	}
	if (swap) {
		[x2, x3] = [x3, x2];
		[z2, z3] = [z3, z2];
	}
	let x = (x2 * powP(z2, P25519 - 2n)) % P25519;
	const out = new Uint8Array(32);
	for (let i = 0; i < 32; i++) {
		out[i] = Number(x & 0xffn);
		x >>= 8n;
	}
	return out;
}

export class E2EE {
	readonly client: BaseClient;
	private readonly keyBackupConfig?: E2EEKeyBackupConfig;
	private loginKey?: { keyId: number | string; privKey: Buffer };
	constructor(client: BaseClient, keyBackupConfig?: E2EEKeyBackupConfig) {
		this.client = client;
		this.keyBackupConfig = keyBackupConfig;
	}

	/**
	 * Creates and uploads a complete V1 backup for every server registered self key.
	 * The supplied PIN must be the account's existing backup PIN/passcode. This
	 * overwrites the account backup; certificate chain trust is the caller's job.
	 * Official-app restore verification is still required. Auto registration is
	 * opt-in because it replaces the account's existing backup after group-key creation.
	 * If any registered private key is unavailable or malformed, the upload is refused.
	 */
	public async registerE2EEKeyBackup(options: RegisterE2EEKeyBackupOptions = {}) {
		const mid = this.client.profile?.mid;
		if (!mid) throw new Error("E2EE key backup requires a logged-in profile mid");
		const pin = options.pin ?? this.keyBackupConfig?.pin;
		if (!pin)
			throw new Error("E2EE key backup requires the account's existing backup PIN/passcode");
		const sgxPublicKeys = options.sgxPublicKeys ?? this.keyBackupConfig?.sgxPublicKeys;
		if (!sgxPublicKeys?.length)
			throw new Error("E2EE key backup requires at least one trusted SGX public key");
		const registered = await this.client.talk.getE2EEPublicKeys();
		if (!registered.length) throw new Error("No server-registered self E2EE keys were returned");
		const entries: import("./key_backup.ts").BackupEntry[] = [];
		const keyIds: number[] = [];
		let masterKeyCopy: Buffer | undefined;
		let seed: Buffer | undefined;
		try {
			for (const row of registered) {
				const raw = row as unknown as {
					keyId?: number;
					keyData?: string | Buffer;
					2?: number;
					4?: string | Buffer;
				};
				const keyId = raw.keyId ?? raw[2];
				if (keyId === undefined) throw new Error("A server-registered E2EE key has no keyId");
				if (keyIds.includes(keyId))
					throw new Error(`Duplicate server-registered E2EE keyId ${keyId}`);
				keyIds.push(keyId);
				const keyData = raw.keyData ?? raw[4];
				if (keyData === undefined || keyData === null)
					throw new Error(`Server-registered E2EE key ${keyId} has no keyData`);
				const registeredPublicKey = Buffer.isBuffer(keyData)
					? Buffer.from(keyData)
					: Buffer.from(keyData, "binary");
				if (registeredPublicKey.length !== 32)
					throw new Error(`Server-registered E2EE key ${keyId} keyData is not 32 bytes`);
				const stored = await this.getE2EESelfKeyDataByKeyId(keyId);
				if (typeof stored?.privKey !== "string")
					throw new Error(`Private key for registered E2EE key ${keyId} is missing or invalid`);
				const privateKey = Buffer.from(stored.privKey, "base64");
				entries.push({ metadata: [1, keyId], value: privateKey });
				if (privateKey.length !== 32)
					throw new Error(`Private key for registered E2EE key ${keyId} is not 32 bytes`);
				if (!this.verifyE2EEKeyPair(privateKey, registeredPublicKey))
					throw new Error(`Private key for registered E2EE key ${keyId} does not match the server`);
			}
			entries.push({ metadata: [2], value: pin });
			const timestamp = options.timestamp ?? Date.now();
			const masterKey =
				options.masterKey ?? this.keyBackupConfig?.masterKey ?? (await this.storedMasterKey());
			if (masterKey) {
				if (masterKey.key.length !== 16) throw new Error("E2EE backup master key must be 16 bytes");
				masterKeyCopy = Buffer.from(masterKey.key);
				entries.push({ metadata: [3, masterKey.timestamp], value: masterKeyCopy });
			}
			const blob = await createV1KeyBackup({ mid, pin, timestamp, entries, sgxPublicKeys });
			seed = blob.seed;
			await this.client.e2eeKeyBackup.createE2EEKeyBackupEnforced({
				request: {
					blobHeader: blob.header as unknown as string,
					blobPayload: blob.payload as unknown as string,
					reason: options.reason ?? 1,
				},
			});
			try {
				await this.client.storage.set(
					"e2eeKeyBackup:registration",
					JSON.stringify({
						headerHash: blob.headerHash.toString("hex"),
						payloadHash: blob.payloadHash.toString("hex"),
						timestamp,
						keyIds,
					}),
				);
			} catch (error) {
				this.e2eeLog("E2EE key backup uploaded, but registration metadata could not be stored", {
					failed: true,
				});
			}
			return { headerHash: blob.headerHash, payloadHash: blob.payloadHash, keyIds, timestamp };
		} finally {
			seed?.fill(0);
			masterKeyCopy?.fill(0);
			for (const entry of entries) if (entry.value instanceof Uint8Array) entry.value.fill(0);
		}
	}

	/** Returns backup presence and missing registered key IDs without exposing stored hashes. */
	public async getE2EEKeyBackupStatus(): Promise<E2EEKeyBackupStatus> {
		const info = await this.client.e2eeKeyBackup.getE2EEKeyBackupInfo();
		return {
			missingKeyIds: info.missingKeyIds ?? [],
			hasHeaderHash: Boolean(info.blobHeaderHash),
			hasPayloadHash: Boolean(info.blobPayloadHash),
			startTimeMillis: info.startTimeMillis,
			endTimeMillis: info.endTimeMillis,
		};
	}

	/**
	 * Describe a backup blob's encoding and fields without exposing values.
	 * Use this to diagnose a real header/payload/recovery-key blob safely.
	 */
	public inspectE2EEKeyBackupBlob(input: Uint8Array | string): BackupBlobInspection {
		return inspectBackupBlob(input);
	}

	/**
	 * Certificate url-hash list from `/EKBS4`. The hash-to-certificate
	 * mapping is not confirmed; restore needs trusted SGX keys supplied
	 * explicitly or a `resolveCertificates` callback.
	 */
	public async getE2EEKeyBackupCertificates(): Promise<{ urlHashList: string[] }> {
		const certs = await this.client.e2eeKeyBackup.getE2EEKeyBackupCertificates();
		return { urlHashList: certs.urlHashList ?? [] };
	}

	private async storedMasterKey(): Promise<{ timestamp: number; key: Buffer } | undefined> {
		try {
			const raw = await this.client.storage.get("e2eeKeyBackup:masterKey");
			if (typeof raw !== "string") return undefined;
			const parsed = JSON.parse(raw) as { timestamp?: number; key?: string };
			if (typeof parsed.timestamp !== "number" || typeof parsed.key !== "string") return undefined;
			const key = Buffer.from(parsed.key, "base64");
			return key.length === 16 ? { timestamp: parsed.timestamp, key } : undefined;
		} catch {
			return undefined;
		}
	}

	/**
	 * Restore the account's V1 key backup (key migration) and import the
	 * recovered private keys into storage, verifying each against the
	 * server-registered public key when available. Failures carry the
	 * stage that failed; see `key_backup_restore.ts` for what is
	 * confirmed vs inferred. Not yet verified on a real account.
	 */
	public async restoreE2EEKeyBackup(
		options: RestoreE2EEKeyBackupOptions,
	): Promise<RestoreE2EEKeyBackupResult> {
		const mid = this.client.profile?.mid;
		if (!mid) throw new Error("E2EE key backup restore requires a logged-in profile mid");
		const registered = new Map<number, Buffer>();
		try {
			for (const row of await this.client.talk.getE2EEPublicKeys()) {
				const raw = row as unknown as {
					keyId?: number;
					keyData?: string | Buffer;
					2?: number;
					4?: string | Buffer;
				};
				const keyId = raw.keyId ?? raw[2];
				const keyData = raw.keyData ?? raw[4];
				if (keyId !== undefined && keyData !== undefined && keyData !== null) {
					registered.set(
						keyId,
						Buffer.isBuffer(keyData) ? Buffer.from(keyData) : Buffer.from(keyData, "binary"),
					);
				}
			}
		} catch (error) {
			this.e2eeLog(
				"restoreE2EEKeyBackupRegisteredKeysFailed",
				error instanceof Error ? { name: error.name } : { name: "Error" },
			);
		}
		const verifiedKeyIds: number[] = [];
		const unverifiedKeyIds: number[] = [];
		const result = await restoreV1KeyBackup(this.client.e2eeKeyBackup, {
			...options,
			mid,
			importKey: async ({ keyId, privateKey }) => {
				const publicKey = Buffer.from(nacl.scalarMult.base(new Uint8Array(privateKey)));
				const expected = registered.get(keyId);
				if (expected && !expected.equals(publicKey)) {
					throw new Error(
						`Restored private key ${keyId} does not match the server-registered public key; not imported`,
					);
				}
				await this.saveE2EESelfKeyDataByKeyId(keyId, {
					keyId,
					privKey: privateKey.toString("base64"),
					pubKey: publicKey.toString("base64"),
				});
				(expected ? verifiedKeyIds : unverifiedKeyIds).push(keyId);
			},
			importMasterKey: async ({ timestamp, key }) => {
				await this.client.storage.set(
					"e2eeKeyBackup:masterKey",
					JSON.stringify({ timestamp: Number(timestamp), key: key.toString("base64") }),
				);
			},
		});
		const latest = result.importedKeyIds[result.importedKeyIds.length - 1];
		if (latest !== undefined) {
			const data = await this.getE2EESelfKeyDataByKeyId(latest);
			if (data) await this.saveE2EESelfKeyData(data);
		}
		return { ...result, verifiedKeyIds, unverifiedKeyIds };
	}

	/** Delete the account's E2EE key backup and local registration metadata. */
	public async deleteE2EEKeyBackup(): Promise<void> {
		await this.client.e2eeKeyBackup.deleteE2EEKeyBackup({ request: {} });
		try {
			await this.client.storage.delete("e2eeKeyBackup:registration");
		} catch (error) {
			this.e2eeLog(
				"deleteE2EEKeyBackupMetadataFailed",
				error instanceof Error ? { name: error.name } : { name: "Error" },
			);
		}
	}

	/**
	 * Create and upload a Lifetime key backup (`/LKBS4`) for every
	 * server-registered self key. Factor type 1 is taken as the PIN and
	 * type 2 as the password; that mapping is inferred. The master key
	 * must be the account's existing one (option, config, or a previously
	 * restored one); inventing one can desync the backup. Not yet
	 * verified on a real account.
	 */
	public async createLifetimeKeyBackup(options: CreateLifetimeKeyBackupOptions = {}) {
		const mid = this.client.profile?.mid;
		if (!mid) throw new Error("Lifetime key backup requires a logged-in profile mid");
		const sgxPublicKeys = options.sgxPublicKeys ?? this.keyBackupConfig?.sgxPublicKeys;
		if (!sgxPublicKeys?.length)
			throw new Error("Lifetime key backup requires at least one trusted SGX public key");
		const masterKey =
			options.masterKey ?? this.keyBackupConfig?.masterKey ?? (await this.storedMasterKey());
		if (!masterKey)
			throw new Error("Lifetime key backup requires the account's existing master key");
		if (masterKey.key.length !== 16) throw new Error("Lifetime master key must be 16 bytes");
		const pin = options.pin ?? this.keyBackupConfig?.pin;
		const factors: { type: 1 | 2; hash16: Buffer }[] = [];
		if (pin)
			factors.push({ type: 1, hash16: await deriveBackupFactorHash(pin, mid, "ARGON2_PIN") });
		if (options.password) {
			factors.push({
				type: 2,
				hash16: await deriveBackupFactorHash(options.password, mid, "ARGON2_PASSWORD"),
			});
		}
		if (!factors.length) throw new Error("Lifetime key backup requires a PIN or password factor");
		const timestamp = options.timestamp ?? Date.now();
		const contents: Parameters<typeof buildLifetimeBackupRequest>[0]["contents"][number][] = [];
		const keyIds: number[] = [];
		let seed: Buffer | undefined;
		try {
			for (const row of await this.client.talk.getE2EEPublicKeys()) {
				const raw = row as unknown as {
					keyId?: number;
					keyData?: string | Buffer;
					2?: number;
					4?: string | Buffer;
				};
				const keyId = raw.keyId ?? raw[2];
				if (keyId === undefined) throw new Error("A server-registered E2EE key has no keyId");
				const keyData = raw.keyData ?? raw[4];
				if (keyData === undefined || keyData === null)
					throw new Error(`Server-registered E2EE key ${keyId} has no keyData`);
				const publicKey = Buffer.isBuffer(keyData)
					? Buffer.from(keyData)
					: Buffer.from(keyData, "binary");
				const stored = await this.getE2EESelfKeyDataByKeyId(keyId);
				if (typeof stored?.privKey !== "string")
					throw new Error(`Private key for registered E2EE key ${keyId} is missing or invalid`);
				const privateKey = Buffer.from(stored.privKey, "base64");
				if (!this.verifyE2EEKeyPair(privateKey, publicKey)) {
					privateKey.fill(0);
					throw new Error(`Private key for registered E2EE key ${keyId} does not match the server`);
				}
				keyIds.push(keyId);
				contents.push({
					keyId,
					content: {
						type: 1,
						contentTimestamp: timestamp,
						masterKeyTimestamp: masterKey.timestamp,
						privateKey,
						publicKey,
					},
				});
			}
			if (!contents.length) throw new Error("No server-registered self E2EE keys were returned");
			if (options.ifsKey) {
				contents.push({
					content: {
						type: 2,
						contentTimestamp: timestamp,
						masterKeyTimestamp: masterKey.timestamp,
						ifsKey: options.ifsKey,
					},
				});
			}
			const request = buildLifetimeBackupRequest({
				mid,
				timestamp,
				masterKeyTimestamp: masterKey.timestamp,
				masterKey: masterKey.key,
				factors,
				sgxPublicKeys,
				contents,
			});
			seed = request.seed;
			await this.client.lifetimeKeyBackup.createLifetimeKeyBackup({
				request: {
					blobHeader: request.blobHeader as unknown as string,
					payloadDataList: request.payloadDataList.map((item) => ({
						metadata: item.metadata as never,
						blobPayload: item.blobPayload as unknown as string,
					})),
				},
			});
			return { keyIds, timestamp, masterKeyTimestamp: masterKey.timestamp };
		} finally {
			seed?.fill(0);
			for (const factor of factors) factor.hash16.fill(0);
			for (const { content } of contents) {
				if (content.type === 1) content.privateKey.fill(0);
			}
		}
	}

	/**
	 * Restore a Lifetime backup. The transport (`sendClaim`) is injected
	 * because the Lifetime restore endpoint/response shape is not
	 * confirmed. Recovered keys are matched to server registrations by
	 * public key; unmatched keys are stored under a fingerprint slot.
	 */
	public async restoreLifetimeKeyBackup(
		options: RestoreLifetimeKeyBackupOptions,
	): Promise<RestoreLifetimeResult & { matchedKeyIds: number[]; unmatchedKeys: number }> {
		const mid = this.client.profile?.mid;
		if (!mid) throw new Error("Lifetime key backup restore requires a logged-in profile mid");
		const byPublicKey = new Map<string, number>();
		try {
			for (const row of await this.client.talk.getE2EEPublicKeys()) {
				const raw = row as unknown as {
					keyId?: number;
					keyData?: string | Buffer;
					2?: number;
					4?: string | Buffer;
				};
				const keyId = raw.keyId ?? raw[2];
				const keyData = raw.keyData ?? raw[4];
				if (keyId !== undefined && keyData !== undefined && keyData !== null) {
					const publicKey = Buffer.isBuffer(keyData)
						? Buffer.from(keyData)
						: Buffer.from(keyData, "binary");
					byPublicKey.set(publicKey.toString("hex"), keyId);
				}
			}
		} catch (error) {
			this.e2eeLog(
				"restoreLifetimeRegisteredKeysFailed",
				error instanceof Error ? { name: error.name } : { name: "Error" },
			);
		}
		const matchedKeyIds: number[] = [];
		let unmatchedKeys = 0;
		const result = await restoreLifetime({
			...options,
			mid,
			importKey: async ({ privateKey, publicKey }) => {
				const keyId = byPublicKey.get(publicKey.toString("hex"));
				const value = {
					...(keyId !== undefined ? { keyId } : {}),
					privKey: privateKey.toString("base64"),
					pubKey: publicKey.toString("base64"),
				};
				if (keyId !== undefined) {
					await this.saveE2EESelfKeyDataByKeyId(keyId, value);
					matchedKeyIds.push(keyId);
				} else {
					const slot = crypto.createHash("sha256").update(publicKey).digest("hex").slice(0, 16);
					await this.client.storage.set(`e2eeKeys:unmatched:${slot}`, JSON.stringify(value));
					unmatchedKeys++;
				}
			},
			importIfsKey: async (ifsKey) => {
				await this.client.storage.set("e2eeKeyBackup:ifsKey", ifsKey.toString("base64"));
			},
		});
		return { ...result, matchedKeyIds, unmatchedKeys };
	}
	public verifyE2EEKeyPair(privKey: Buffer, registeredPubKey: Buffer): boolean {
		const derivedPub = nacl.scalarMult.base(new Uint8Array(privKey));
		return Buffer.from(derivedPub).equals(registeredPubKey);
	}

	public async verifyStoredKeyAgainstServer(
		keyId: number | string,
		privKey: Buffer,
	): Promise<boolean> {
		return (await this.checkStoredKeyAgainstServer(keyId, privKey)) === true;
	}

	private async checkStoredKeyAgainstServer(
		keyId: number | string,
		privKey: Buffer,
	): Promise<boolean | undefined> {
		try {
			const registeredKeys = await this.client.talk.getE2EEPublicKeys();
			for (const key of registeredKeys) {
				const regKeyId = key.keyId ?? (key as unknown as { "2"?: number })[2];
				if (String(regKeyId) === String(keyId)) {
					const regKeyData = key.keyData ?? (key as unknown as { "4"?: string })[4];
					if (!regKeyData) continue;
					const registeredPubKey = Buffer.from(regKeyData);
					return this.verifyE2EEKeyPair(privKey, registeredPubKey);
				}
			}
		} catch (_e) {
			this.e2eeLog("verifyStoredKeyAgainstServerFailed", _e);
		}
		// An unavailable/missing server key is not evidence of a match.
		return undefined;
	}

	/** Run only after login has installed the token. Never rotate keys on failure. */
	public async verifyLoginKey(): Promise<void> {
		const key = this.loginKey;
		if (!key) return;
		const verified = await this.checkStoredKeyAgainstServer(key.keyId, key.privKey);
		if (verified === false) {
			throw new InternalError(
				"E2EEKeyMismatch",
				"Login key does not match the server-registered public key; no replacement key was registered",
			);
		}
		this.loginKey = undefined;
	}

	public async getE2EESelfKeyData(mid: string): Promise<LooseType> {
		try {
			const keyData = JSON.parse((await this.client.storage.get("e2eeKeys:" + mid)) as string);
			if (keyData && keyData.privKey && keyData.pubKey) {
				// A new QR login can repair an old mislabelled key without deleting storage.
				const refreshed =
					keyData.keyId === undefined
						? undefined
						: await this.getE2EESelfKeyDataByKeyId(keyData.keyId);
				if (refreshed?.privKey && refreshed?.pubKey) return refreshed;
				return keyData;
			}
		} catch (_e) {
			/* Do Nothing */
		}
		const keys = await this.client.talk.getE2EEPublicKeys();
		for (let i = 0; i < keys.length; i++) {
			const key = keys[i];
			const keyId = key.keyId ?? (key as unknown as { "2"?: string })[2];
			const _keyData = await this.getE2EESelfKeyDataByKeyId(keyId);
			if (_keyData) {
				await this.saveE2EESelfKeyData(_keyData);
				return _keyData;
			}
		}
		throw new InternalError(
			"NoE2EEKey",
			"E2EE Key has not been saved, try register `saveE2EESelfKeyDataByKeyId` or use E2EE Login",
		);
	}
	public async getE2EESelfKeyDataByKeyId(keyId: string | number): Promise<LooseType> {
		try {
			return JSON.parse((await this.client.storage.get("e2eeKeys:" + keyId)) as string);
		} catch (_e) {
			/* Do Nothing */
		}
	}
	public async saveE2EESelfKeyDataByKeyId(keyId: string | number, value: LooseType) {
		await this.client.storage.set("e2eeKeys:" + keyId, JSON.stringify(value));
	}
	public async saveE2EESelfKeyData(value: LooseType) {
		await this.client.storage.set("e2eeKeys:" + this.client.profile?.mid, JSON.stringify(value));
	}
	public async getE2EELocalPublicKey(
		mid: string,
		keyId?: string | number | undefined,
	): Promise<Buffer | GroupKey> {
		const toType = this.client.getToType(mid);

		if (toType === LINETypes.enums.MIDType.USER) {
			// Cache keys must include the mid: LINE key ids are small
			// per-account counters (each user's first key is typically 1 or 2),
			// so a keyId-only cache key collides across contacts and returns
			// one contact's public key for another — producing wrong ECDH
			// shared secrets and undecryptable messages.
			const cacheKey = `e2eePublicKeys:${mid}:${keyId}`;
			let key: string | undefined = undefined;
			if (keyId !== undefined) {
				key = (await this.client.storage.get(cacheKey)) as string;
			}
			let receiverKeyData: LINETypes.E2EENegotiationResult;
			if (!key) {
				receiverKeyData = await this.client.talk.negotiateE2EEPublicKey({ mid });
				const specVersion = receiverKeyData.specVersion;
				if (specVersion === -1) {
					throw new InternalError("Not support E2EE", `${mid}`);
				}
				const publicKey = receiverKeyData.publicKey;
				const receiverKeyId = publicKey.keyId;
				if (keyId === undefined || receiverKeyId == keyId) {
					key = Buffer.from(publicKey.keyData).toString("base64");
					await this.client.storage.set(`e2eePublicKeys:${mid}:${receiverKeyId}`, key);
				} else {
					throw new InternalError(
						"No E2EEKey",
						`E2EE key id ${keyId} not found on ${mid}, key id should be ${receiverKeyId}`,
					);
				}
			}
			return Buffer.from(key, "base64");
		} else {
			// `keyId` is the groupKeyId taken from the message envelope; the
			// signature also allows the string form, so normalise it once.
			let requestedKeyId = keyId === undefined ? undefined : Number(keyId);
			if (requestedKeyId !== undefined && !Number.isFinite(requestedKeyId)) {
				// A key id that is not a number names no generation, and
				// passing it on would put NaN on the wire; ask for the current
				// key instead, which is what happened before key ids were used
				// to pick the generation.
				this.e2eeLog("getE2EELocalPublicKeyInvalidGroupKeyId", mid);
				requestedKeyId = undefined;
			}
			const cached = await this.getCachedE2EEGroupKey(mid, requestedKeyId);
			if (cached) {
				return cached;
			}
			let e2eeGroupSharedKey: LINETypes.Pb1_U3 | undefined;
			if (requestedKeyId !== undefined) {
				// LINE rotates a group's shared key whenever the membership
				// changes, so a message must be decrypted with the generation
				// it was encrypted under. Asking for the last key here decrypts
				// every older message with the wrong key and the GCM tag check
				// fails ("unable to authenticate data") for the whole group.
				try {
					e2eeGroupSharedKey = await this.client.talk.getE2EEGroupSharedKey({
						keyVersion: 2,
						chatMid: mid,
						groupKeyId: requestedKeyId,
					});
				} catch (error) {
					if (error instanceof InternalError && error.data.code == "NOT_FOUND") {
						// The server no longer serves that generation; the last
						// key is still the best guess, as it was before.
						this.e2eeLog("getE2EELocalPublicKeyGroupKeyIdNotFound", mid);
					} else {
						throw error;
					}
				}
			}
			if (!e2eeGroupSharedKey) {
				try {
					e2eeGroupSharedKey = await this.client.talk.getLastE2EEGroupSharedKey({
						keyVersion: 2,
						chatMid: mid,
					});
				} catch (error) {
					if (error instanceof InternalError && error.data.code == "NOT_FOUND") {
						e2eeGroupSharedKey = await this.tryRegisterE2EEGroupKey(mid);
					} else {
						throw error;
					}
				}
			}
			return await this.unwrapE2EEGroupSharedKey(mid, e2eeGroupSharedKey);
		}
	}

	private async getCachedE2EEGroupKey(
		mid: string,
		keyId: number | undefined,
	): Promise<GroupKey | undefined> {
		// Without a requested generation the caller wants whatever key is
		// current, and only the server knows that.
		if (keyId === undefined) {
			return undefined;
		}
		// `e2eeGroupKeys:${mid}` held a single key per group, so two
		// generations of a rotated key kept evicting each other and every
		// lookup went back to the server for the wrong one. The per-keyId slot
		// is the real cache; the unsuffixed one is read for storages written
		// by earlier versions.
		for (const cacheKey of [`e2eeGroupKeys:${mid}:${keyId}`, `e2eeGroupKeys:${mid}`]) {
			const cached = (await this.client.storage.get(cacheKey)) as string;
			if (!cached) {
				continue;
			}
			const groupKey = JSON.parse(cached) as GroupKey;
			if (Number(groupKey.keyId) === keyId) {
				return groupKey;
			}
			this.e2eeLog("getE2EELocalPublicKeykeyIdMismatch", mid);
		}
		return undefined;
	}

	/** ECDH against the key creator's public key, then AES-256-CBC over the
	 *  wrapped shared key — the same for a keyed and for a last-key fetch. */
	private async unwrapE2EEGroupSharedKey(
		mid: string,
		e2eeGroupSharedKey: LINETypes.Pb1_U3,
	): Promise<GroupKey> {
		const groupKeyId = e2eeGroupSharedKey.groupKeyId;
		const creator = e2eeGroupSharedKey.creator;
		const creatorKeyId = e2eeGroupSharedKey.creatorKeyId;
		const receiverKeyId = e2eeGroupSharedKey.receiverKeyId;
		const encryptedSharedKey = Buffer.from(e2eeGroupSharedKey.encryptedSharedKey);
		const selfKey = Buffer.from(
			(await this.getE2EESelfKeyDataByKeyId(receiverKeyId))["privKey"],
			"base64",
		);
		const creatorKey = await this.getE2EELocalPublicKey(creator, creatorKeyId);

		const aesKey = this.generateSharedSecret(selfKey, creatorKey as Buffer);
		const aes_key = this.getSHA256Sum(Buffer.from(aesKey), "Key");
		const aes_iv = this.xor(this.getSHA256Sum(Buffer.from(aesKey), "IV"));

		this.e2eeLog("getE2EELocalPublicKeyAESInfo", {
			aes_key,
			aes_iv,
			encryptedSharedKey,
		});
		const decipher = crypto.createDecipheriv("aes-256-cbc", aes_key, aes_iv);
		const plainText = Buffer.concat([decipher.update(encryptedSharedKey), decipher.final()]);
		this.e2eeLog("getE2EELocalPublicKeyDecryptedLength", plainText.length);
		const decrypted = plainText.toString("base64");
		this.e2eeLog("getE2EELocalPublicKeyDecrypted", decrypted);
		const data: GroupKey = {
			privKey: decrypted,
			keyId: groupKeyId,
		};
		const key = JSON.stringify(data);
		await this.client.storage.set(`e2eeGroupKeys:${mid}:${groupKeyId}`, key);
		// Consumers that predate the per-keyId slot only know the unsuffixed
		// one, so keep it pointing at the key used most recently.
		await this.client.storage.set(`e2eeGroupKeys:${mid}`, key);
		return data;
	}
	public async tryRegisterE2EEGroupKey(chatMid: string): Promise<LINETypes.Pb1_U3> {
		const e2eePublicKeys = await this.client.talk.getLastE2EEPublicKeys({
			chatMid,
		});
		const members: string[] = [];
		const keyIds: number[] = [];
		const encryptedSharedKeys: Buffer[] = [];
		const selfKeyId = e2eePublicKeys[this.client.profile!.mid].keyId;
		const selfKeyData = await this.getE2EESelfKeyDataByKeyId(selfKeyId);
		if (!selfKeyData) {
			throw new InternalError(
				"NoE2EEKey",
				"E2EE Key has not been saved, try register `saveE2EESelfKeyDataByKeyId` or use E2EE Login",
			);
		}
		const selfKey = Buffer.from(selfKeyData.privKey, "base64");
		// Clamp the key like every key the LINE apps create. They run X25519
		// over all 256 bits of the scalar without clamping, so an unclamped key
		// gives them different message keys than linejs (#301).
		const private_key = clampX25519(crypto.randomBytes(32));
		for (const mid in e2eePublicKeys) {
			if (Object.prototype.hasOwnProperty.call(e2eePublicKeys, mid)) {
				const key = e2eePublicKeys[mid];
				members.push(mid);
				const { keyId, keyData } = key;
				keyIds.push(keyId);

				const aesKey = this.generateSharedSecret(selfKey, Buffer.from(keyData));
				const aes_key = this.getSHA256Sum(Buffer.from(aesKey), "Key");
				const aes_iv = this.xor(this.getSHA256Sum(Buffer.from(aesKey), "IV"));
				const cipher = crypto.createCipheriv("aes-256-cbc", aes_key, aes_iv);
				const encryptedSharedKey = Buffer.concat([cipher.update(private_key), cipher.final()]);
				encryptedSharedKeys.push(encryptedSharedKey);
			}
		}
		const result = await this.client.talk.registerE2EEGroupKey({
			keyVersion: 1,
			chatMid,
			keyIds,
			members,
			encryptedSharedKeys,
		});
		if (this.keyBackupConfig?.autoRegisterAfterGroupKeyCreation) {
			try {
				await this.registerE2EEKeyBackup();
			} catch (error) {
				const safe =
					error instanceof Error
						? { name: error.name, message: error.message }
						: { name: "Error", message: String(error) };
				this.e2eeLog("autoE2EEKeyBackupFailed", safe);
				try {
					await this.keyBackupConfig.onError?.(error);
				} catch (callbackError) {
					this.e2eeLog(
						"autoE2EEKeyBackupOnErrorFailed",
						callbackError instanceof Error
							? { name: callbackError.name, message: callbackError.message }
							: { name: "Error", message: String(callbackError) },
					);
				}
			}
		}
		return result;
	}
	public generateSharedSecret(privateKey: Buffer, publicKey: Buffer): Uint8Array {
		this.e2eeLog("generateSharedSecretKeyInfo", {
			privateKey: privateKey.length,
			publicKey: publicKey.length,
		});
		return sharedKey(Uint8Array.from(privateKey), Uint8Array.from(publicKey));
	}

	/**
	 * ECDH with a group private key, as the LINE apps compute it: over the raw
	 * scalar, without clamping. For a clamped key (every key the LINE apps
	 * create) this is plain X25519. Group keys created by linejs before #301
	 * were not clamped, and this makes them readable by the LINE apps again.
	 *
	 * Only group keys take this path. A linejs account key is used with the
	 * public key it registered, which was derived with clamping.
	 */
	public generateGroupSharedSecret(groupPrivateKey: Buffer, publicKey: Buffer): Uint8Array {
		if (groupPrivateKey.length === 32 && !isClampedX25519(groupPrivateKey)) {
			return x25519Unclamped(groupPrivateKey, publicKey);
		}
		return this.generateSharedSecret(groupPrivateKey, publicKey);
	}

	/**
	 * Shared secrets to try when decrypting. Messages linejs itself sent under
	 * an unclamped group key before #301 used clamped X25519, so that one is
	 * tried second.
	 */
	#decryptionSecrets(privateKey: Buffer, publicKey: Buffer, isGroupKey: boolean): Uint8Array[] {
		if (!isGroupKey) return [this.generateSharedSecret(privateKey, publicKey)];
		const secret = this.generateGroupSharedSecret(privateKey, publicKey);
		if (privateKey.length === 32 && !isClampedX25519(privateKey)) {
			return [secret, this.generateSharedSecret(privateKey, publicKey)];
		}
		return [secret];
	}

	public xor(buf: Buffer): Buffer {
		const bufLength = Math.floor(buf.length / 2);
		const buf2 = Buffer.alloc(bufLength);
		for (let i = 0; i < bufLength; i++) {
			buf2[i] = buf[i] ^ buf[bufLength + i];
		}
		return buf2;
	}

	public getSHA256Sum(...args: (string | Buffer)[]): Buffer {
		const hash = crypto.createHash("sha256");
		for (let arg of args) {
			if (typeof arg === "string") {
				arg = Buffer.from(arg);
			}
			hash.update(arg);
		}
		return hash.digest();
	}

	public encryptAESECB(aesKey: Buffer, plainData: Buffer): Buffer {
		const cipher = crypto.createCipheriv("aes-256-ecb", aesKey, new Uint8Array(0));
		cipher.setAutoPadding(false);
		return Buffer.concat([cipher.update(plainData), cipher.final()]);
	}

	public async decodeE2EEKeyV1(
		data: LooseType,
		secret: Buffer,
	): Promise<
		| {
				keyId: LooseType;
				privKey: Buffer;
				pubKey: Buffer;
				e2eeVersion: LooseType;
		  }
		| undefined
	> {
		if (data.encryptedKeyChain) {
			const encryptedKeyChain = Buffer.from(data.encryptedKeyChain, "base64");
			const keyId = data.keyId;
			const publicKey = Buffer.from(data.publicKey, "base64");
			const e2eeVersion = data.e2eeVersion;
			const keys = this.decryptKeyChainEntries(publicKey, secret, encryptedKeyChain);
			const selected = keys.find((key) => String(key.keyId) === String(keyId));
			if (!selected) {
				throw new InternalError("NoE2EEKey", "Requested keyId is absent from the login keychain");
			}
			const { privKey, pubKey } = selected;
			// Server verification is deferred until the login token is installed.
			this.loginKey = { keyId, privKey };
			// Keep historical generations under their own IDs, never the selected ID.
			for (const key of keys) {
				await this.client.storage.set(
					"e2eeKeys:" + key.keyId,
					JSON.stringify({
						keyId: key.keyId,
						privKey: key.privKey.toString("base64"),
						pubKey: key.pubKey.toString("base64"),
						e2eeVersion,
					}),
				);
			}
			return {
				keyId,
				privKey,
				pubKey,
				e2eeVersion,
			};
		}
	}
	public decryptKeyChain(
		publicKey: Buffer,
		privateKey: Buffer,
		encryptedKeyChain: Buffer,
		keyId?: number | string,
	): Buffer[] {
		const keys = this.decryptKeyChainEntries(publicKey, privateKey, encryptedKeyChain);
		const selected =
			keyId === undefined
				? keys.length === 1
					? keys[0]
					: undefined
				: keys.find((key) => String(key.keyId) === String(keyId));
		if (!selected) {
			throw new InternalError("NoE2EEKey", "A matching keyId is required for the login keychain");
		}
		return [selected.privKey, selected.pubKey];
	}

	private decryptKeyChainEntries(
		publicKey: Buffer,
		privateKey: Buffer,
		encryptedKeyChain: Buffer,
	): Array<{ keyId: number; privKey: Buffer; pubKey: Buffer }> {
		const sharedSecret = this.generateSharedSecret(privateKey, publicKey);
		const aesKey = this.getSHA256Sum(Buffer.from(sharedSecret), "Key");
		const aesIv = this.xor(this.getSHA256Sum(Buffer.from(sharedSecret), "IV"));
		const decipher = crypto.createDecipheriv("aes-256-cbc", aesKey, aesIv);
		decipher.setAutoPadding(false);
		const keychainData = Buffer.concat([decipher.update(encryptedKeyChain), decipher.final()]);
		const entries = this.client.thrift.readThriftStruct(keychainData)[1];
		if (!Array.isArray(entries) || entries.length === 0) {
			throw new InternalError("NoE2EEKey", "Login keychain is empty or malformed");
		}
		const seen = new Set<number>();
		return entries.map((entry) => {
			const keyId = entry[2];
			if (!Number.isInteger(keyId) || seen.has(keyId)) {
				throw new InternalError(
					"NoE2EEKey",
					"Login keychain contains an invalid or duplicate keyId",
				);
			}
			seen.add(keyId);
			const pubKey = Buffer.from(entry[4]);
			const privKey = Buffer.from(entry[5]);
			if (
				privKey.length !== 32 ||
				pubKey.length !== 32 ||
				!this.verifyE2EEKeyPair(privKey, pubKey)
			) {
				throw new InternalError("NoE2EEKey", "Login keychain contains an invalid key pair");
			}
			return { keyId, privKey, pubKey };
		});
	}

	public encryptDeviceSecret(
		publicKey: Buffer,
		privateKey: Buffer,
		encryptedKeyChain: Buffer,
	): Buffer {
		const sharedSecret = this.generateSharedSecret(privateKey, publicKey);
		const aesKey = this.getSHA256Sum(Buffer.from(sharedSecret), "Key");
		encryptedKeyChain = this.xor(this.getSHA256Sum(encryptedKeyChain));
		const cipher = crypto.createCipheriv("aes-256-ecb", aesKey, new Uint8Array(0));
		cipher.setAutoPadding(false);
		const keychainData = Buffer.concat([cipher.update(encryptedKeyChain), cipher.final()]);
		return keychainData;
	}

	public generateAAD(a: string, b: string, c: number, d: number, e = 2, f = 0): Buffer {
		let aad = Buffer.alloc(0);
		aad = Buffer.concat([aad, Buffer.from(a)]);
		aad = Buffer.concat([aad, Buffer.from(b)]);
		aad = Buffer.concat([aad, this.getIntBytes(c)]);
		aad = Buffer.concat([aad, this.getIntBytes(d)]);
		aad = Buffer.concat([aad, this.getIntBytes(e)]);
		aad = Buffer.concat([aad, this.getIntBytes(f)]);
		return aad;
	}
	public getIntBytes(i: number): Uint8Array {
		const j = 4;
		let res: Uint8Array;

		if (j ** 2 === 16) {
			const buffer = new ArrayBuffer(4);
			const view = new DataView(buffer);
			view.setInt32(0, i);
			res = new Uint8Array(buffer);
		} else {
			const buffer = new ArrayBuffer(8);
			const view = new DataView(buffer);
			view.setBigInt64(0, BigInt(i));
			res = new Uint8Array(buffer);
		}
		return res;
	}

	public async encryptE2EEMessage(
		to: string,
		data: string | Location | Record<string, LooseType>,
		contentType: LINETypes.ContentType = 0,
		specVersion = 2,
	): Promise<Buffer[]> {
		contentType = ContentType(contentType) ?? 0;
		const _from = this.client.profile?.mid as string;
		const selfKeyData = await this.getE2EESelfKeyData(_from);

		if (to.length === 0 || ![0, 1, 2].includes(this.client.getToType(to) ?? -1)) {
			throw new InternalError("Invalid mid", to);
		}

		const senderKeyId = selfKeyData.keyId;
		let receiverKeyId, keyData;

		if (this.client.getToType(to) === LINETypes.enums.MIDType.USER) {
			const privateKey = Buffer.from(selfKeyData.privKey, "base64");
			const receiverKeyData = await this.client.talk.negotiateE2EEPublicKey({
				mid: to,
			});
			specVersion = receiverKeyData.specVersion;

			if (specVersion === -1) {
				throw new InternalError("Not support E2EE", `${to}`);
			}

			const publicKey = receiverKeyData.publicKey;
			receiverKeyId = publicKey.keyId;
			const receiverKeyDataBuffer = Buffer.from(publicKey.keyData);
			keyData = this.generateSharedSecret(privateKey, receiverKeyDataBuffer);
		} else {
			const groupK = (await this.getE2EELocalPublicKey(to, undefined)) as GroupKey;
			const privK = Buffer.from(groupK.privKey, "base64");
			const pubK = Buffer.from(selfKeyData.pubKey, "base64");
			receiverKeyId = groupK.keyId;
			keyData = this.generateGroupSharedSecret(privK, pubK);
		}
		if (contentType === LINETypes.enums.ContentType.LOCATION && typeof data === "object") {
			return this.encryptE2EELocationMessage(
				senderKeyId,
				receiverKeyId,
				Buffer.from(keyData),
				specVersion,
				data as Location,
				to,
				_from,
			);
		} else if (
			specVersion === 1 &&
			this.client.getToType(to) !== LINETypes.enums.MIDType.USER &&
			(typeof data === "string" || data instanceof Buffer)
		) {
			return this.encryptE2EETextMessageV1(senderKeyId, receiverKeyId, Buffer.from(keyData), data);
		} else if (typeof data === "string" || data instanceof Buffer) {
			return this.encryptE2EETextMessage(
				senderKeyId,
				receiverKeyId,
				Buffer.from(keyData),
				specVersion,
				data,
				to,
				_from,
			);
		} else {
			return this.encryptE2EEMessageByData(
				senderKeyId,
				receiverKeyId,
				Buffer.from(keyData),
				specVersion,
				data,
				to,
				_from,
				contentType,
			);
		}
	}

	public encryptE2EETextMessage(
		senderKeyId: number,
		receiverKeyId: number,
		keyData: Buffer,
		specVersion: number,
		text: string | Buffer,
		to: string,
		_from: string,
	): Buffer[] {
		const salt = crypto.randomBytes(16);
		const gcmKey = this.getSHA256Sum(keyData, salt, Buffer.from("Key"));
		const aad = this.generateAAD(to, _from, senderKeyId, receiverKeyId, specVersion, 0);
		const sign = crypto.randomBytes(12);
		const data = Buffer.from(JSON.stringify({ text: text.toString() }));
		const encData = this.encryptE2EEMessageV2(data, gcmKey, sign, aad);

		const bSenderKeyId = Buffer.from(this.getIntBytes(senderKeyId));
		const bReceiverKeyId = Buffer.from(this.getIntBytes(receiverKeyId));

		this.e2eeLog(
			"encryptE2EETextMessageSenderKeyId",
			`${senderKeyId} (${bSenderKeyId.toString("hex")})`,
		);
		this.e2eeLog(
			"encryptE2EETextMessageReceiverKeyId",
			`${receiverKeyId} (${bReceiverKeyId.toString("hex")})`,
		);

		return [salt, encData, sign, bSenderKeyId, bReceiverKeyId];
	}

	/**
	 * Letter Sealing spec-1 text chunks for a group: AES-256-CBC with the key and
	 * IV derived from the shared secret and an 8-byte salt (what
	 * `decryptE2EEMessageV1` reads). The 16-byte signature chunk matches what the
	 * PC LINE client sends (captured with Frida): AES-256-ECB, under the same AES
	 * key, of the two halves of SHA-256(ciphertext) XORed together.
	 *
	 * Verified for group text only.
	 */
	public encryptE2EETextMessageV1(
		senderKeyId: number,
		receiverKeyId: number,
		keyData: Buffer,
		text: string | Buffer,
	): Buffer[] {
		const salt = crypto.randomBytes(8);
		const key = this.getSHA256Sum(keyData, salt, Buffer.from("Key"));
		const iv = this.xor(this.getSHA256Sum(keyData, salt, Buffer.from("IV")));
		const cipher = crypto.createCipheriv("aes-256-cbc", key, iv);
		const encData = Buffer.concat([
			cipher.update(Buffer.from(JSON.stringify({ text: text.toString() }))),
			cipher.final(),
		]);
		const ecb = crypto.createCipheriv("aes-256-ecb", key, null);
		ecb.setAutoPadding(false);
		const sign = Buffer.concat([ecb.update(this.xor(this.getSHA256Sum(encData))), ecb.final()]);
		return [
			salt,
			encData,
			sign,
			Buffer.from(this.getIntBytes(senderKeyId)),
			Buffer.from(this.getIntBytes(receiverKeyId)),
		];
	}

	public encryptE2EEMessageByData(
		senderKeyId: number,
		receiverKeyId: number,
		keyData: Buffer,
		specVersion: number,
		rawdata: Record<string, LooseType>,
		to: string,
		_from: string,
		contentType: number,
	): Buffer[] {
		const salt = crypto.randomBytes(16);
		const gcmKey = this.getSHA256Sum(keyData, salt, Buffer.from("Key"));
		const aad = this.generateAAD(to, _from, senderKeyId, receiverKeyId, specVersion, contentType);
		const sign = crypto.randomBytes(12);
		const data = Buffer.from(JSON.stringify(rawdata));
		const encData = this.encryptE2EEMessageV2(data, gcmKey, sign, aad);

		const bSenderKeyId = Buffer.from(this.getIntBytes(senderKeyId));
		const bReceiverKeyId = Buffer.from(this.getIntBytes(receiverKeyId));

		this.e2eeLog(
			"encryptE2EEDataMessageSenderKeyId",
			`${senderKeyId} (${bSenderKeyId.toString("hex")})`,
		);
		this.e2eeLog(
			"encryptE2EEDataMessageReceiverKeyId",
			`${receiverKeyId} (${bReceiverKeyId.toString("hex")})`,
		);

		return [salt, encData, sign, bSenderKeyId, bReceiverKeyId];
	}

	public encryptE2EELocationMessage(
		senderKeyId: number,
		receiverKeyId: number,
		keyData: Buffer,
		specVersion: number,
		location: Location,
		to: string,
		_from: string,
	): Buffer[] {
		const salt = crypto.randomBytes(16);
		const gcmKey = this.getSHA256Sum(keyData, salt, Buffer.from("Key"));
		const aad = this.generateAAD(to, _from, senderKeyId, receiverKeyId, specVersion, 15);
		const sign = crypto.randomBytes(12);
		const data = Buffer.from(JSON.stringify({ location: location }));
		const encData = this.encryptE2EEMessageV2(data, gcmKey, sign, aad);

		const bSenderKeyId = Buffer.from(this.getIntBytes(senderKeyId));
		const bReceiverKeyId = Buffer.from(this.getIntBytes(receiverKeyId));

		this.e2eeLog(
			"encryptE2EELocationMessageSenderKeyId",
			`${senderKeyId} (${bSenderKeyId.toString("hex")})`,
		);
		this.e2eeLog(
			"encryptE2EELocationMessageReceiverKeyId",
			`${receiverKeyId} (${bReceiverKeyId.toString("hex")})`,
		);

		return [salt, encData, sign, bSenderKeyId, bReceiverKeyId];
	}

	public encryptE2EEMessageV2(data: Buffer, gcmKey: Buffer, nonce: Buffer, aad: Buffer): Buffer {
		this.e2eeLog("createCipheriv", { data, gcmKey, nonce, aad });
		const cipher = crypto.createCipheriv("aes-256-gcm", gcmKey, nonce);
		cipher.setAAD(aad);
		const encrypted = Buffer.concat([cipher.update(data), cipher.final()]);
		const tag = cipher.getAuthTag();
		return Buffer.concat([encrypted, tag]);
	}

	public async decryptE2EEMessage(messageObj: Message): Promise<Message> {
		if (
			(messageObj.contentType === "NONE" ||
				messageObj.contentType === LINETypes.enums.ContentType.NONE) &&
			messageObj.chunks
		) {
			const [text, meta] = await this.decryptE2EETextMessage(messageObj);
			messageObj.text = text;
			messageObj.contentMetadata = {
				...messageObj.contentMetadata,
				...meta,
			};
		} else if (
			(messageObj.contentType === "LOCATION" ||
				messageObj.contentType === LINETypes.enums.ContentType.LOCATION) &&
			messageObj.chunks
		) {
			messageObj.location = await this.decryptE2EELocationMessage(messageObj);
		}

		return messageObj;
	}

	public async decryptE2EETextMessage(
		messageObj: Message,
		isSelf = false,
	): Promise<[string, Record<string, string>]> {
		const _from = messageObj.from;
		const to = messageObj.to;
		if (_from === this.client.profile?.mid) {
			isSelf = true;
		}
		const toType = messageObj.toType;
		const metadata = messageObj.contentMetadata;
		const specVersion = metadata.e2eeVersion || "2";
		const contentType = messageObj.contentType;
		const chunks = messageObj.chunks.map((chunk) =>
			typeof chunk === "string" ? Buffer.from(chunk, "utf-8") : chunk,
		);
		const senderKeyId = byte2int(chunks[3]);
		const receiverKeyId = byte2int(chunks[4]);
		this.e2eeLog("decryptE2EETextMessageSenderKeyId", senderKeyId);
		this.e2eeLog("decryptE2EETextMessageReceiverKeyId", receiverKeyId);

		let privK: Buffer;
		let pubK: LooseType;
		let selfPubKey: Buffer | undefined;

		if (toType === LINETypes.enums.MIDType.USER || toType === "USER") {
			// #88: pin self-key by id from envelope.
			const selfKeyId = isSelf ? senderKeyId : receiverKeyId;
			let selfKey = await this.getE2EESelfKeyDataByKeyId(selfKeyId);
			if (!selfKey) {
				selfKey = await this.getE2EESelfKeyData(this.client.profile!.mid);
			}
			privK = Buffer.from(selfKey.privKey, "base64");
			selfPubKey = Buffer.from(selfKey.pubKey, "base64");
			pubK = await this.getE2EELocalPublicKey(
				isSelf ? to : _from,
				isSelf ? receiverKeyId : senderKeyId,
			);
		} else {
			const selfKey = await this.getE2EESelfKeyData(this.client.profile!.mid);
			selfPubKey = Buffer.from(selfKey.pubKey, "base64");
			const groupK = (await this.getE2EELocalPublicKey(to, receiverKeyId)) as GroupKey;
			privK = Buffer.from(groupK.privKey, "base64");
			pubK = selfPubKey;
			if (_from !== this.client.profile?.mid) {
				pubK = await this.getE2EELocalPublicKey(_from, senderKeyId);
			}
		}

		const isGroupKey = !(toType === LINETypes.enums.MIDType.USER || toType === "USER");
		let decrypted;
		if (specVersion === "2") {
			decrypted = this.decryptE2EEMessageV2(
				to,
				_from,
				chunks,
				privK,
				pubK,
				parseInt(specVersion),
				contentType as number,
				isGroupKey,
			);
		} else {
			decrypted = this.decryptE2EEMessageV1(chunks, privK, pubK, isGroupKey);
		}
		const text = decrypted.text || "";
		const meta: Record<string, string> = {};
		for (const key in decrypted) {
			if (key === "text") {
				continue;
			}
			if (Object.prototype.hasOwnProperty.call(decrypted, key)) {
				const val = decrypted[key];
				if (typeof val === "string") {
					meta[key] = val;
				} else {
					meta[key] = JSON.stringify(val);
				}
			}
		}
		return [text, meta];
	}
	public async decryptE2EELocationMessage(messageObj: Message, isSelf = false): Promise<Location> {
		const _from = messageObj.from;
		if (_from === this.client.profile?.mid) {
			isSelf = true;
		}
		const to = messageObj.to;
		const toType = messageObj.toType;
		const metadata = messageObj.contentMetadata;
		const specVersion = metadata.e2eeVersion || "2";
		// Incoming messages carry the enum *name* (e.g. "LOCATION") because
		// rename_thrift maps numeric enums back to strings. The AAD needs the
		// numeric value (LOCATION = 15) — passing the string through produced
		// NaN → 0 in getIntBytes, so decryption always failed GCM auth.
		const contentType =
			typeof messageObj.contentType === "string"
				? LINETypes.enums.ContentType[messageObj.contentType]
				: messageObj.contentType;
		const chunks = messageObj.chunks.map((chunk) =>
			typeof chunk === "string" ? Buffer.from(chunk, "utf-8") : chunk,
		);

		const senderKeyId = byte2int(chunks[3]);
		const receiverKeyId = byte2int(chunks[4]);
		this.e2eeLog("decryptE2EELocationMessageSenderKeyId", senderKeyId);
		this.e2eeLog("decryptE2EELocationMessageReceiverKeyId", receiverKeyId);

		let privK: Buffer;
		let pubK: LooseType;

		if (toType === LINETypes.enums.MIDType.USER || toType === "USER") {
			// #88: pin self-key by id from envelope.
			const selfKeyId = isSelf ? senderKeyId : receiverKeyId;
			let selfKey = await this.getE2EESelfKeyDataByKeyId(selfKeyId);
			if (!selfKey) {
				selfKey = await this.getE2EESelfKeyData(this.client.profile!.mid as string);
			}
			privK = Buffer.from(selfKey.privKey, "base64");
			pubK = await this.getE2EELocalPublicKey(
				isSelf ? to : _from,
				isSelf ? receiverKeyId : senderKeyId,
			);
		} else {
			const selfKey = await this.getE2EESelfKeyData(this.client.profile?.mid as string);
			const groupK = (await this.getE2EELocalPublicKey(to, receiverKeyId)) as GroupKey;
			privK = Buffer.from(groupK.privKey, "base64");
			pubK = Buffer.from(selfKey.pubKey, "base64");
			if (_from !== this.client.profile?.mid) {
				pubK = await this.getE2EELocalPublicKey(_from, senderKeyId);
			}
		}

		const isGroupKey = !(toType === LINETypes.enums.MIDType.USER || toType === "USER");
		let decrypted;
		if (specVersion === "2") {
			decrypted = this.decryptE2EEMessageV2(
				to,
				_from,
				chunks,
				privK,
				pubK,
				parseInt(specVersion),
				contentType as number,
				isGroupKey,
			);
		} else {
			decrypted = this.decryptE2EEMessageV1(chunks, privK, pubK, isGroupKey);
		}

		return decrypted.location || undefined;
	}
	public async decryptE2EEDataMessage(
		messageObj: Message,
		isSelf = false,
	): Promise<Record<string, LooseType>> {
		const _from = messageObj.from;
		const to = messageObj.to;
		if (_from === this.client.profile?.mid) {
			isSelf = true;
		}
		const toType = messageObj.toType;
		const metadata = messageObj.contentMetadata;
		const specVersion = metadata.e2eeVersion || "2";
		const contentType =
			typeof messageObj.contentType === "string"
				? LINETypes.enums.ContentType[messageObj.contentType]
				: messageObj.contentType;
		const chunks = messageObj.chunks.map((chunk) =>
			typeof chunk === "string" ? Buffer.from(chunk, "utf-8") : chunk,
		);

		const senderKeyId = byte2int(chunks[3]);
		const receiverKeyId = byte2int(chunks[4]);

		let privK: Buffer;
		let pubK: LooseType;

		if (toType === LINETypes.enums.MIDType.USER || toType === "USER") {
			// #88: pin self-key by id from envelope.
			const selfKeyId = isSelf ? senderKeyId : receiverKeyId;
			let selfKey = await this.getE2EESelfKeyDataByKeyId(selfKeyId);
			if (!selfKey) {
				selfKey = await this.getE2EESelfKeyData(this.client.profile?.mid as string);
			}
			privK = Buffer.from(selfKey.privKey, "base64");
			pubK = await this.getE2EELocalPublicKey(
				isSelf ? to : _from,
				isSelf ? receiverKeyId : senderKeyId,
			);
		} else {
			const selfKey = await this.getE2EESelfKeyData(this.client.profile?.mid as string);
			privK = Buffer.from(selfKey.privKey, "base64");
			const groupK = (await this.getE2EELocalPublicKey(to, receiverKeyId)) as GroupKey;
			privK = Buffer.from(groupK.privKey, "base64");
			pubK = Buffer.from(selfKey.pubKey, "base64");
			if (_from !== this.client.profile?.mid) {
				pubK = await this.getE2EELocalPublicKey(_from, senderKeyId);
			}
		}

		const isGroupKey = !(toType === LINETypes.enums.MIDType.USER || toType === "USER");
		let decrypted;
		if (specVersion === "2") {
			decrypted = this.decryptE2EEMessageV2(
				to,
				_from,
				chunks,
				privK,
				pubK,
				parseInt(specVersion),
				contentType as number,
				isGroupKey,
			);
		} else {
			decrypted = this.decryptE2EEMessageV1(chunks, privK, pubK, isGroupKey);
		}

		return decrypted || {};
	}

	public decryptE2EEMessageV1(
		chunks: Buffer[],
		privK: Buffer,
		pubK: Buffer,
		/** True when `privK` is a group shared key. */
		isGroupKey = false,
	): LooseType {
		this.e2eeLog("decryptE2EEMessageV1_arg", {
			chunks,
			privK,
			pubK,
		});
		const salt = chunks[0];
		const message = chunks[1];
		const _sign = chunks[2];
		const [aesKey, ...fallbacks] = this.#decryptionSecrets(privK, pubK, isGroupKey);
		if (fallbacks.length) {
			try {
				return this.#decryptV1WithSecret(salt, message, aesKey);
			} catch (error) {
				this.e2eeLog("decryptE2EEMessageV1UnclampedFailed", String(error));
				return this.#decryptV1WithSecret(salt, message, fallbacks[0]);
			}
		}
		return this.#decryptV1WithSecret(salt, message, aesKey);
	}

	#decryptV1WithSecret(salt: Buffer, message: Buffer, aesKey: Uint8Array): LooseType {
		const aes_key = this.getSHA256Sum(Buffer.from(aesKey), salt, "Key");
		const aes_iv = this.xor(this.getSHA256Sum(Buffer.from(aesKey), salt, "IV"));
		this.e2eeLog("decryptE2EEMessageV1", {
			aes_key,
			aes_iv,
			message,
		});

		let decrypted: Buffer | undefined;

		// 最初の試行
		try {
			const decipher = crypto.createDecipheriv("aes-256-cbc", aes_key, aes_iv);
			decrypted = Buffer.concat([decipher.update(message), decipher.final()]);
		} catch (_error) {
			// エラー時は新しい decipher オブジェクトを作成
			const decipher2 = crypto.createDecipheriv("aes-256-cbc", aes_key, aes_iv);
			decipher2.setAutoPadding(false);
			decrypted = Buffer.concat([decipher2.update(message), decipher2.final()]);
		}

		this.e2eeLog("decryptE2EEMessageV1DecryptedMessage", decrypted.toString("utf-8"));
		return JSON.parse(decrypted.toString("utf-8"));
	}

	public decryptE2EEMessageV2(
		to: string,
		_from: string,
		chunks: Buffer[],
		privK: Buffer,
		pubK: Buffer,
		specVersion = 2,
		contentType = 0,
		/** True when `privK` is a group shared key. */
		isGroupKey = false,
	): LooseType {
		const salt = chunks[0];
		const message = chunks[1];
		const sign = chunks[2];
		const senderKeyId = byte2int(chunks[3]);
		const receiverKeyId = byte2int(chunks[4]);
		const aad = this.generateAAD(to, _from, senderKeyId, receiverKeyId, specVersion, contentType);
		const [aesKey, ...fallbacks] = this.#decryptionSecrets(privK, pubK, isGroupKey);
		if (fallbacks.length) {
			try {
				return this.#decryptV2WithSecret(salt, message, sign, aad, aesKey);
			} catch (error) {
				this.e2eeLog("decryptE2EEMessageV2UnclampedFailed", String(error));
				return this.#decryptV2WithSecret(salt, message, sign, aad, fallbacks[0]);
			}
		}
		return this.#decryptV2WithSecret(salt, message, sign, aad, aesKey);
	}

	#decryptV2WithSecret(
		salt: Buffer,
		message: Buffer,
		sign: Buffer,
		aad: Buffer,
		aesKey: Uint8Array,
	): LooseType {
		const ciphertext = message.subarray(0, -16);
		const tag = message.subarray(-16);
		const gcmKey = this.getSHA256Sum(Buffer.from(aesKey), salt, "Key");

		let decrypted;

		this.e2eeLog("decryptE2EEMessageV2Info", {
			iv: sign.length,
			key: gcmKey.length,
			tag: tag.length,
			aad: aad.length,
			encrypted: ciphertext.length,
		});

		// 最初の試行
		try {
			const decipher = crypto.createDecipheriv("aes-256-gcm", gcmKey, sign);
			decipher.setAuthTag(tag);
			decipher.setAAD(aad);
			decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
		} catch (error) {
			if (error instanceof Error) {
				this.e2eeLog("decryptE2EEMessageV2DecryptionFailed", error.message);
			}
			// エラー時は新しい decipher オブジェクトを作成
			try {
				const decipher2 = crypto.createDecipheriv("aes-256-gcm", gcmKey, sign);
				decipher2.setAuthTag(tag);
				decipher2.setAAD(aad);
				decipher2.setAutoPadding(false);
				decrypted = Buffer.concat([decipher2.update(ciphertext), decipher2.final()]);
			} catch (retryError) {
				if (retryError instanceof Error) {
					this.e2eeLog("decryptE2EEMessageV2DecryptionFailed", retryError.message);
				}
				throw retryError;
			}
		}

		this.e2eeLog("decryptE2EEMessageV2DecryptedMessage", decrypted);
		return JSON.parse(decrypted.toString());
	}

	private e2eeLog(type: string, message: LooseType) {
		this.client.log("e2ee", { type, message });
	}

	public createSqrSecret(base64Only: boolean = false): [Uint8Array, string] {
		const { secretKey, publicKey } = nacl.box.keyPair();
		const secret = encodeURIComponent(Buffer.from(publicKey).toString("base64"));
		const version = 1;

		if (base64Only) {
			return [Buffer.from(secretKey), Buffer.from(publicKey).toString("base64")];
		}
		return [Buffer.from(secretKey), `?secret=${secret}&e2eeVersion=${version}`];
	}

	public async registerE2EEKeyPair(): Promise<
		{ keyId: number; privKey: Buffer; pubKey: Buffer; e2eeVersion: number } | undefined
	> {
		const keyPair = nacl.box.keyPair();
		const privKey = Buffer.from(keyPair.secretKey);
		const pubKey = Buffer.from(keyPair.publicKey);
		try {
			const registered = await this.client.talk.registerE2EEPublicKey({
				publicKey: {
					version: 1,
					keyId: 0,
					keyData: pubKey,
					createdTime: 0,
				},
			});
			const keyId = registered.keyId;
			const keyData = {
				keyId,
				privKey: privKey.toString("base64"),
				pubKey: pubKey.toString("base64"),
				e2eeVersion: 1,
			};
			await this.client.storage.set("e2eeKeys:" + keyId, JSON.stringify(keyData));
			await this.saveE2EESelfKeyData(keyData);
			this.e2eeLog("registerE2EEKeyPairSuccess", { keyId });
			return { keyId, privKey, pubKey, e2eeVersion: 1 };
		} catch (e) {
			this.e2eeLog("registerE2EEKeyPairFailed", e);
			return undefined;
		}
	}

	// for e2ee next

	_encryptAESCTR(aesKey: Buffer, nonce: Buffer, data: Buffer): Buffer {
		// deno not support ctr !
		const cipher = crypto.createCipheriv("aes-256-ctr", aesKey, nonce);
		const encrypted = Buffer.concat([cipher.update(data), cipher.final()]);
		return encrypted;
	}

	async __encryptAESCTR(aesKey: Buffer, nonce: Buffer, data: Buffer): Promise<Buffer> {
		const aesKeyArrayBuffer = aesKey.buffer.slice(
			aesKey.byteOffset,
			aesKey.byteOffset + aesKey.byteLength,
		);
		const dataArrayBuffer = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);

		return Buffer.from(
			await globalThis.crypto.subtle.encrypt(
				{
					name: "AES-CTR",
					// @ts-expect-error: will fix cuz typescript version change
					counter: nonce,
					length: 32,
				},
				await globalThis.crypto.subtle.importKey(
					"raw",
					new Uint8Array(aesKeyArrayBuffer as ArrayBuffer),
					"AES-CTR",
					false,
					["encrypt"],
				),
				new Uint8Array(dataArrayBuffer as ArrayBuffer),
			),
		);
	}

	___encryptAESCTR(aesKey: Buffer, nonce: Buffer, data: Buffer): Buffer {
		// Convert Buffer to WordArray
		const key = CryptoJS.lib.WordArray.create(aesKey);
		const iv = CryptoJS.lib.WordArray.create(nonce);
		const plaintext = CryptoJS.lib.WordArray.create(data);

		// Encrypt using AES-CTR
		const encrypted = CryptoJS.AES.encrypt(plaintext, key, {
			iv: iv,
			mode: CryptoJS.mode.CTR,
			padding: CryptoJS.pad.NoPadding, // No padding for AES-CTR
		});

		// Convert WordArray ciphertext back to Buffer
		const ciphertext = Buffer.from(encrypted.ciphertext.toString(CryptoJS.enc.Hex), "hex");

		return ciphertext;
	}

	_decryptAESCTR(aesKey: Buffer, nonce: Buffer, data: Buffer): Buffer {
		const decipher = crypto.createDecipheriv("aes-256-ctr", aesKey, nonce);
		const decrypted = Buffer.concat([decipher.update(data), decipher.final()]);
		return decrypted;
	}

	async ___decryptAESCTR(aesKey: Buffer, nonce: Buffer, data: Buffer): Promise<Buffer> {
		return Buffer.from(
			await globalThis.crypto.subtle.decrypt(
				{
					name: "AES-CTR",
					// @ts-expect-error: will fix cuz typescript version change
					counter: nonce,
					length: 32,
				},
				await globalThis.crypto.subtle.importKey(
					"raw",
					aesKey as unknown as BufferSource,
					"AES-CTR",
					false,
					["decrypt"],
				),
				data,
			),
		);
	}

	__decryptAESCTR(aesKey: Buffer, nonce: Buffer, data: Buffer): Buffer {
		const keyWordArray = CryptoJS.lib.WordArray.create(aesKey);
		const nonceWordArray = CryptoJS.lib.WordArray.create(nonce);

		const encryptedData = CryptoJS.lib.WordArray.create(data);

		const decrypted = CryptoJS.AES.decrypt(
			{
				ciphertext: encryptedData,
			} as CryptoJS.lib.CipherParams,
			keyWordArray,
			{
				mode: CryptoJS.mode.CTR,
				iv: nonceWordArray,
				padding: CryptoJS.pad.NoPadding, // No padding
			},
		);

		return Buffer.from(decrypted.toString(CryptoJS.enc.Hex), "hex");
	}

	signData(data: Buffer, key: Buffer): Buffer {
		const hmac = crypto.createHmac("sha256", key);
		hmac.update(data);
		return hmac.digest();
	}

	async deriveKeyMaterial(
		keyMaterial: Buffer,
	): Promise<{ encKey: Buffer; macKey: Buffer; nonce: Buffer }> {
		const derived = await new Promise<Buffer>((resolve, reject) => {
			// ???
			crypto.hkdf(
				"sha256",
				keyMaterial,
				new Uint8Array(0),
				"FileEncryption",
				76,
				(err, derivedKey) => {
					if (err) {
						reject(err);
					}
					resolve(Buffer.from(derivedKey));
				},
			);
		});
		return {
			encKey: derived.slice(0, 32),
			macKey: derived.slice(32, 64),
			// ???
			nonce: Buffer.concat([derived.slice(64, 76), new Uint8Array(4)]),
		};
	}

	async encryptByKeyMaterial(
		rawData: Buffer,
		keyMaterial?: Buffer,
		options: {
			/**
			 * Tag the ciphertext the way LINE tags videos: an HMAC over the
			 * SHA-256 of each 128 KiB chunk instead of over the ciphertext.
			 */
			chunked?: boolean;
		} = {},
	): Promise<{ keyMaterial: string; encryptedData: Buffer }> {
		// Encrypt file for E2EE Next
		if (!keyMaterial) {
			keyMaterial = crypto.randomBytes(32);
		}
		const keys = await this.deriveKeyMaterial(keyMaterial);
		const encData = await this.__encryptAESCTR(keys.encKey, keys.nonce, rawData);
		const sign = this.signData(options.chunked ? chunkDigests(encData) : encData, keys.macKey);

		return {
			keyMaterial: keyMaterial.toString("base64"),
			encryptedData: Buffer.concat([encData, sign]),
		};
	}

	async decryptByKeyMaterial(rawData: Buffer, keyMaterial: Buffer | string): Promise<Buffer> {
		// Decrypt file for E2EE Next
		if (typeof keyMaterial === "string") {
			keyMaterial = Buffer.from(keyMaterial, "base64");
		}
		const keys = await this.deriveKeyMaterial(keyMaterial);
		if (rawData.length < 32) {
			throw new InternalError(
				"E2EEMediaError",
				`encrypted data too short (${rawData.length} bytes) to contain HMAC`,
			);
		}
		const encData = rawData.subarray(0, -32);
		const sign = rawData.subarray(-32);
		// Videos from the LINE app carry the chunked tag (#291); other media and
		// older linejs uploads tag the whole ciphertext.
		if (
			!crypto.timingSafeEqual(sign, this.signData(encData, keys.macKey)) &&
			!crypto.timingSafeEqual(sign, this.signData(chunkDigests(encData), keys.macKey))
		) {
			throw new InternalError(
				"E2EEMediaError",
				"HMAC verification failed: ciphertext was tampered with or keyMaterial is wrong",
			);
		}
		return await this.___decryptAESCTR(keys.encKey, keys.nonce, encData);
	}

	/**
	 * AES-GCM-SIV authenticated decryption. RFC 8452.
	 *
	 * Used as a low-level primitive by {@link decryptEncryptedQrIdentifier}
	 * (LINE's newer secure-login / QR-identity flow). Matches CHRLINE-Patch's
	 * `e2ee._decryptAESGCMSIV`.
	 *
	 * @param gcmsivKey - 16 or 32-byte symmetric key.
	 * @param nonce     - 12-byte nonce.
	 * @param data      - ciphertext concatenated with the 16-byte tag.
	 * @param aad       - optional additional authenticated data.
	 */
	decryptAESGCMSIV(gcmsivKey: Buffer, nonce: Buffer, data: Buffer, aad?: Buffer): Buffer {
		const aead = gcmsiv(toU8(gcmsivKey), toU8(nonce), aad ? toU8(aad) : undefined);
		return Buffer.from(aead.decrypt(toU8(data)));
	}

	/**
	 * Decrypt an encrypted QR identifier received during LINE's
	 * secure-login / secondary-device handshake.
	 *
	 * The wire layout is `<12-byte nonce><ciphertext+16-byte tag>` keyed by
	 * an ECDH-derived shared secret over Curve25519 (the same shared-secret
	 * helper {@link generateSharedSecret} returns).
	 *
	 * Mirrors CHRLINE-Patch's `e2ee.decryptEncryptedQrIdentifier`.
	 */
	decryptEncryptedQrIdentifier(
		encryptedQrIdentifier: Buffer,
		privateKey: Buffer,
		publicKey: Buffer,
	): Buffer {
		const sharedSecret = this.generateSharedSecret(privateKey, publicKey);
		const NONCE_SIZE = 12;
		return this.decryptAESGCMSIV(
			Buffer.from(sharedSecret),
			encryptedQrIdentifier.subarray(0, NONCE_SIZE),
			encryptedQrIdentifier.subarray(NONCE_SIZE),
		);
	}
}

// Coerce a Node Buffer (subclass of Uint8Array but flagged by TS as a
// distinct type) into the plain Uint8Array view that @noble/ciphers expects.
function toU8(b: Buffer | Uint8Array): Uint8Array {
	return new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
}

export default E2EE;

function byte2int(t: Buffer) {
	let e = 0;
	const s = t.length;
	for (let i = 0; i < s; i++) {
		e = 256 * e + t[i];
	}
	return e;
}

function _bin2bytes(k: string) {
	const e: number[] = [];
	for (let i = 0; i < k.length / 2; i++) {
		const _i = parseInt(k.substring(i * 2, i * 2 + 2), 16);
		e.push(_i);
	}
	return new Uint8Array(e);
}
