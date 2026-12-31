import { Buffer } from "node:buffer";
import type { KeyObject } from "node:crypto";
import {
	createLifetimeV2Payload,
	createLifetimeV3Header,
	createLifetimeV3RestoreClaim,
	createV1RestoreClaim,
	decryptLifetimeV2Payload,
	decryptLifetimeV2RecoveryKey,
	decryptV1Payload,
	decryptV1RecoveryKey,
	deriveBackupFactorHash,
	type LifetimeFactor,
	type LifetimePayloadContent,
} from "./key_backup.ts";
import {
	backupBlobBytes,
	type BackupBlobInspection,
	inspectBackupBlob,
} from "./key_backup_blob.ts";

/**
 * Key migration / restore orchestration for `/EKBS4` (V1) and the
 * Lifetime backup (`/LKBS4`).
 *
 * Flow: backup info -> SGX certificates -> restore claim -> restore RPC
 * -> recovery-key decryption -> payload decryption -> import into the
 * caller's key store. Every failure is reported with the stage that
 * failed, and no secret material is included in results or errors.
 *
 * What is confirmed: the `/EKBS4` path and that the info/certificate
 * APIs answer on a real account. The claim/recovery/payload layouts are
 * the ones implemented in `key_backup.ts`; the password factor
 * derivation (`ARGON2_PASSWORD`) and the Lifetime restore response shape
 * are inferred and marked as such. None of this has been verified
 * end-to-end against a real account yet.
 *
 * A wrong PIN can permanently lock a backup (exception code
 * PERMANENTLY_LOCKED), so by default only the first secret candidate is
 * sent to the server. Trying further candidates requires explicitly
 * opting in with `allowMultipleRestoreAttempts`.
 */

export type KeyBackupRestoreStage =
	| "info"
	| "certificates"
	| "claim"
	| "restore"
	| "recovery-key"
	| "payload"
	| "import";

export class KeyBackupRestoreError extends Error {
	readonly stage: KeyBackupRestoreStage;
	readonly attempts: KeyBackupRestoreAttempt[];
	constructor(
		stage: KeyBackupRestoreStage,
		message: string,
		attempts: KeyBackupRestoreAttempt[] = [],
	) {
		super(message);
		this.name = "KeyBackupRestoreError";
		this.stage = stage;
		this.attempts = attempts;
	}
}

export interface KeyBackupRestoreAttempt {
	/** Candidate label, e.g. "pin" or "password:ARGON2_PASSWORD". Never the secret. */
	candidate: string;
	stage: KeyBackupRestoreStage;
	ok: boolean;
	/** Error name/message only; never contains secret material. */
	error?: string;
}

export interface SecretCandidate {
	label: string;
	secret: string;
	/** Argon2 associated-data string. "ARGON2_PIN" is the known PIN form. */
	associatedData: string;
	/** True when this derivation is inferred rather than confirmed. */
	inferred?: boolean;
}

/**
 * Ordered secret candidates for a PIN and/or password.
 * The PIN form is the derivation already used for backup creation;
 * password forms are inferred and only tried when opted in.
 */
export function secretCandidates(input: { pin?: string; password?: string }): SecretCandidate[] {
	const candidates: SecretCandidate[] = [];
	if (input.pin) {
		candidates.push({ label: "pin", secret: input.pin, associatedData: "ARGON2_PIN" });
	}
	if (input.password) {
		candidates.push({
			label: "password:ARGON2_PASSWORD",
			secret: input.password,
			associatedData: "ARGON2_PASSWORD",
			inferred: true,
		});
		candidates.push({
			label: "password:ARGON2_PIN",
			secret: input.password,
			associatedData: "ARGON2_PIN",
			inferred: true,
		});
	}
	if (input.pin && input.password) {
		candidates.push({
			label: "pin:ARGON2_PASSWORD",
			secret: input.pin,
			associatedData: "ARGON2_PASSWORD",
			inferred: true,
		});
	}
	return candidates;
}

/** Structural subset of E2EEKeyBackupService used by the restore flow. */
export interface KeyBackupRestoreService {
	getE2EEKeyBackupInfo(): Promise<{
		blobHeaderHash?: string;
		blobPayloadHash?: string;
		missingKeyIds?: number[];
	}>;
	getE2EEKeyBackupCertificates(): Promise<{ urlHashList?: string[] }>;
	restoreE2EEKeyBackup(param: {
		request: { restoreClaim: string };
	}): Promise<{ recoveryKey: string; blobPayload: string }>;
}

export interface RestoredPrivateKey {
	keyId: number;
	privateKey: Buffer;
}

export interface RestoreKeyBackupOptions {
	mid: string;
	pin?: string;
	password?: string;
	/** Explicit candidates; overrides pin/password derivation. */
	candidates?: SecretCandidate[];
	/** Trusted SGX public keys/certificates. Chain verification is the caller's job. */
	sgxPublicKeys?: readonly (Uint8Array | string | KeyObject)[];
	/**
	 * Resolve the certificate url-hash list into trusted SGX keys.
	 * The hash-to-certificate mapping is not confirmed; callers that know
	 * it can plug it in here. Without this or `sgxPublicKeys`, restore
	 * stops at the certificates stage.
	 */
	resolveCertificates?: (
		urlHashList: string[],
	) => Promise<readonly (Uint8Array | string | KeyObject)[]>;
	/** Import one restored private key into the caller's key store. */
	importKey: (key: RestoredPrivateKey) => Promise<void>;
	/** Import a restored master key (entry type 3), when present. */
	importMasterKey?: (masterKey: { timestamp: number | bigint; key: Buffer }) => Promise<void>;
	/** Skip the info pre-check (e.g. when the caller already fetched it). */
	skipInfoCheck?: boolean;
	/** Send more than one candidate to the server. Lockout risk; opt-in only. */
	allowMultipleRestoreAttempts?: boolean;
	timestamp?: number;
}

export interface RestoreKeyBackupResult {
	importedKeyIds: number[];
	masterKeyTimestamp?: number | bigint;
	/** Whether a PIN entry (type 2) was present and matched the supplied PIN. */
	pinEntry: "absent" | "matched" | "different" | "present-unchecked";
	/** Entry types that were preserved but not imported (unknown layouts). */
	unknownEntryTypes: number[];
	missingKeyIds: number[];
	attempts: KeyBackupRestoreAttempt[];
	recoveryKey: BackupBlobInspection;
	blobPayload: BackupBlobInspection;
}

function errorText(error: unknown): string {
	return error instanceof Error ? `${error.name}: ${error.message}` : String(error);
}

async function resolveSgxKeys(
	service: KeyBackupRestoreService,
	options: RestoreKeyBackupOptions,
	attempts: KeyBackupRestoreAttempt[],
): Promise<readonly (Uint8Array | string | KeyObject)[]> {
	if (options.sgxPublicKeys?.length) return options.sgxPublicKeys;
	let urlHashList: string[] = [];
	try {
		const certs = await service.getE2EEKeyBackupCertificates();
		urlHashList = certs.urlHashList ?? [];
	} catch (error) {
		throw new KeyBackupRestoreError(
			"certificates",
			`getE2EEKeyBackupCertificates failed: ${errorText(error)}`,
			attempts,
		);
	}
	if (!options.resolveCertificates) {
		throw new KeyBackupRestoreError(
			"certificates",
			`server returned ${urlHashList.length} certificate url hash(es), but no trusted SGX keys ` +
				"were supplied and no resolveCertificates callback was given; the hash-to-certificate " +
				"mapping is not confirmed, so supply sgxPublicKeys explicitly",
			attempts,
		);
	}
	const keys = await options.resolveCertificates(urlHashList);
	if (!keys.length) {
		throw new KeyBackupRestoreError(
			"certificates",
			"resolveCertificates returned no SGX keys",
			attempts,
		);
	}
	return keys;
}

/**
 * Restore a V1 E2EE key backup and import the recovered private keys.
 * See the module header for what is confirmed vs inferred.
 */
export async function restoreV1KeyBackup(
	service: KeyBackupRestoreService,
	options: RestoreKeyBackupOptions,
): Promise<RestoreKeyBackupResult> {
	const attempts: KeyBackupRestoreAttempt[] = [];
	let missingKeyIds: number[] = [];
	if (!options.skipInfoCheck) {
		try {
			const info = await service.getE2EEKeyBackupInfo();
			missingKeyIds = info.missingKeyIds ?? [];
			if (!info.blobHeaderHash && !info.blobPayloadHash) {
				throw new KeyBackupRestoreError(
					"info",
					"no E2EE key backup exists for this account (empty blob hashes)",
					attempts,
				);
			}
		} catch (error) {
			if (error instanceof KeyBackupRestoreError) throw error;
			throw new KeyBackupRestoreError(
				"info",
				`getE2EEKeyBackupInfo failed: ${errorText(error)}`,
				attempts,
			);
		}
	}
	const sgxPublicKeys = await resolveSgxKeys(service, options, attempts);
	const candidates = options.candidates ?? secretCandidates(options);
	if (!candidates.length) {
		throw new KeyBackupRestoreError(
			"claim",
			"restore requires a PIN or password candidate",
			attempts,
		);
	}
	const usable = options.allowMultipleRestoreAttempts ? candidates : candidates.slice(0, 1);
	let lastError: KeyBackupRestoreError | undefined;
	for (const candidate of usable) {
		let stage: KeyBackupRestoreStage = "claim";
		let claimSeed: Buffer | undefined;
		let payloadSeed: Buffer | undefined;
		try {
			const pinHash = await deriveBackupFactorHash(
				candidate.secret,
				options.mid,
				candidate.associatedData,
			);
			let claim: Buffer;
			try {
				const created = await createV1RestoreClaim({
					mid: options.mid,
					timestamp: options.timestamp ?? Date.now(),
					pinHash,
					sgxPublicKeys,
				});
				claim = created.claim;
				claimSeed = created.seed;
			} finally {
				pinHash.fill(0);
			}
			stage = "restore";
			const restored = await service.restoreE2EEKeyBackup({
				request: { restoreClaim: claim as unknown as string },
			});
			const recoveryKeyInspection = inspectBackupBlob(restored.recoveryKey);
			const payloadInspection = inspectBackupBlob(restored.blobPayload);
			stage = "recovery-key";
			payloadSeed = decryptV1RecoveryKey(backupBlobBytes(restored.recoveryKey), claimSeed);
			stage = "payload";
			const { metadata, values } = decryptV1Payload(
				backupBlobBytes(restored.blobPayload),
				payloadSeed,
			);
			stage = "import";
			const importedKeyIds: number[] = [];
			const unknownEntryTypes: number[] = [];
			let masterKeyTimestamp: number | bigint | undefined;
			let pinEntry: RestoreKeyBackupResult["pinEntry"] = "absent";
			for (let i = 0; i < metadata.length; i++) {
				const meta = metadata[i];
				const value = values[i];
				const type = Array.isArray(meta) ? Number(meta[0]) : NaN;
				if (type === 1 && Buffer.isBuffer(value) && value.length === 32) {
					const keyId = Number(meta[1]);
					const privateKey = Buffer.from(value);
					try {
						await options.importKey({ keyId, privateKey });
					} finally {
						privateKey.fill(0);
					}
					importedKeyIds.push(keyId);
				} else if (type === 2 && typeof value === "string") {
					pinEntry =
						options.pin === undefined
							? "present-unchecked"
							: value === options.pin
								? "matched"
								: "different";
				} else if (type === 3 && Buffer.isBuffer(value) && value.length === 16) {
					const rawTimestamp = meta[1] as number | bigint;
					masterKeyTimestamp =
						typeof rawTimestamp === "bigint" && rawTimestamp <= BigInt(Number.MAX_SAFE_INTEGER)
							? Number(rawTimestamp)
							: rawTimestamp;
					if (options.importMasterKey) {
						const key = Buffer.from(value);
						try {
							await options.importMasterKey({ timestamp: masterKeyTimestamp, key });
						} finally {
							key.fill(0);
						}
					}
				} else {
					unknownEntryTypes.push(Number.isNaN(type) ? -1 : type);
				}
				if (Buffer.isBuffer(value)) value.fill(0);
			}
			attempts.push({ candidate: candidate.label, stage, ok: true });
			return {
				importedKeyIds,
				...(masterKeyTimestamp !== undefined ? { masterKeyTimestamp } : {}),
				pinEntry,
				unknownEntryTypes,
				missingKeyIds,
				attempts,
				recoveryKey: recoveryKeyInspection,
				blobPayload: payloadInspection,
			};
		} catch (error) {
			attempts.push({
				candidate: candidate.label,
				stage,
				ok: false,
				error: errorText(error),
			});
			lastError = new KeyBackupRestoreError(
				stage,
				`restore failed at ${stage} stage with candidate ${candidate.label}: ${errorText(error)}`,
				attempts,
			);
		} finally {
			claimSeed?.fill(0);
			payloadSeed?.fill(0);
		}
	}
	throw lastError ?? new KeyBackupRestoreError("restore", "restore failed", attempts);
}

export interface LifetimeBackupContentInput {
	content: LifetimePayloadContent;
	/** LetterSealing keyId for type-1 content metadata. */
	keyId?: number;
	/** SingleValueMetadata type for type-2 content. Inferred; default 1. */
	singleValueType?: number;
}

export interface LifetimeBackupRequest {
	blobHeader: Buffer;
	payloadDataList: {
		metadata: {
			e2ee?: { e2EEPublicKeyId: number };
			singleValue?: { type: number };
		};
		blobPayload: Buffer;
	}[];
	/** Sensitive header seed; caller should zero it after upload. */
	seed: Buffer;
}

/**
 * Build a Lifetime backup upload (`createLifetimeKeyBackup` request body):
 * V3 header plus one V2 payload per content item, with Thrift metadata.
 * The single-value metadata type for InitialFullSync content is inferred.
 */
export function buildLifetimeBackupRequest(input: {
	mid: string;
	timestamp: number | bigint;
	masterKeyTimestamp: number | bigint;
	masterKey: Uint8Array;
	factors: readonly LifetimeFactor[];
	sgxPublicKeys: readonly (Uint8Array | string | KeyObject)[];
	contents: readonly LifetimeBackupContentInput[];
}): LifetimeBackupRequest {
	if (!input.contents.length) throw new Error("Lifetime backup requires at least one content item");
	const { header, seed } = createLifetimeV3Header(input);
	const payloadDataList = input.contents.map(({ content, keyId, singleValueType }) => {
		const blobPayload = createLifetimeV2Payload(input.masterKey, content);
		if (content.type === 1) {
			if (keyId === undefined) {
				throw new Error("Lifetime LetterSealing content requires a keyId for its metadata");
			}
			return { metadata: { e2ee: { e2EEPublicKeyId: keyId } }, blobPayload };
		}
		return { metadata: { singleValue: { type: singleValueType ?? 1 } }, blobPayload };
	});
	return { blobHeader: header, payloadDataList, seed };
}

export interface RestoreLifetimeOptions {
	mid: string;
	factorType: 1 | 2;
	/** 16-byte factor hash (e.g. from deriveBackupFactorHash). */
	factorHash: Uint8Array;
	sgxPublicKeys: readonly (Uint8Array | string | KeyObject)[];
	/**
	 * Send the claim and return the server response. The Lifetime restore
	 * endpoint/response shape is not confirmed, so the transport is
	 * injected; `recoveryKey` is expected to be a Lifetime V2 recovery
	 * key blob and `payloads` the V2 payload blobs to decrypt.
	 */
	sendClaim: (
		claim: Buffer,
	) => Promise<{ recoveryKey: string | Uint8Array; payloads: (string | Uint8Array)[] }>;
	importKey: (key: RestoredPrivateKey & { publicKey: Buffer }) => Promise<void>;
	importIfsKey?: (ifsKey: Buffer) => Promise<void>;
	timestamp?: number;
}

export interface RestoreLifetimeResult {
	importedKeyIds: number[];
	ifsKeyImported: boolean;
	unknownContentTypes: number[];
	attempts: KeyBackupRestoreAttempt[];
	recoveryKey: BackupBlobInspection;
	payloads: BackupBlobInspection[];
}

/**
 * Restore a Lifetime backup: V3 claim -> recovery key -> master key ->
 * V2 payloads -> import. Transport and response shape are inferred;
 * see {@link RestoreLifetimeOptions.sendClaim}.
 */
export async function restoreLifetimeKeyBackup(
	options: RestoreLifetimeOptions,
): Promise<RestoreLifetimeResult> {
	const attempts: KeyBackupRestoreAttempt[] = [];
	let stage: KeyBackupRestoreStage = "claim";
	let claimSeed: Buffer | undefined;
	let masterKey: Buffer | undefined;
	try {
		const created = createLifetimeV3RestoreClaim({
			mid: options.mid,
			timestamp: options.timestamp ?? Date.now(),
			factorType: options.factorType,
			factorHash: options.factorHash,
			sgxPublicKeys: options.sgxPublicKeys,
		});
		claimSeed = created.seed;
		stage = "restore";
		const response = await options.sendClaim(created.claim);
		const recoveryKeyInspection = inspectBackupBlob(response.recoveryKey);
		const payloadInspections = response.payloads.map((p) => inspectBackupBlob(p));
		stage = "recovery-key";
		masterKey = decryptLifetimeV2RecoveryKey(
			backupBlobBytes(response.recoveryKey),
			claimSeed,
			options.mid,
		);
		stage = "payload";
		const importedKeyIds: number[] = [];
		const unknownContentTypes: number[] = [];
		let ifsKeyImported = false;
		for (const payload of response.payloads) {
			const content = decryptLifetimeV2Payload(backupBlobBytes(payload), masterKey);
			stage = "import";
			if (content.type === 1) {
				// The payload carries no keyId; the caller maps by public key.
				const privateKey = Buffer.from(content.privateKey);
				try {
					await options.importKey({
						keyId: -1,
						privateKey,
						publicKey: Buffer.from(content.publicKey),
					});
				} finally {
					privateKey.fill(0);
				}
				importedKeyIds.push(-1);
			} else if (content.type === 2) {
				if (options.importIfsKey) {
					const ifsKey = Buffer.from(content.ifsKey);
					try {
						await options.importIfsKey(ifsKey);
					} finally {
						ifsKey.fill(0);
					}
					ifsKeyImported = true;
				}
			} else {
				unknownContentTypes.push((content as { type: number }).type);
			}
			stage = "payload";
		}
		attempts.push({
			candidate: `lifetime-factor-${options.factorType}`,
			stage: "import",
			ok: true,
		});
		return {
			importedKeyIds,
			ifsKeyImported,
			unknownContentTypes,
			attempts,
			recoveryKey: recoveryKeyInspection,
			payloads: payloadInspections,
		};
	} catch (error) {
		attempts.push({
			candidate: `lifetime-factor-${options.factorType}`,
			stage,
			ok: false,
			error: errorText(error),
		});
		throw new KeyBackupRestoreError(
			stage,
			`Lifetime restore failed at ${stage} stage: ${errorText(error)}`,
			attempts,
		);
	} finally {
		claimSeed?.fill(0);
		masterKey?.fill(0);
	}
}
