import { randomUUID } from "node:crypto";
import { chmod, mkdir, readFile, readdir, rename, rm, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { CliError } from "./errors.ts";
import { serialize } from "./output.ts";
import {
	activeProfilePath,
	linejsHome,
	readActiveProfileName,
	resolveProfileLocation,
} from "./paths.ts";

export type StorageValue = string | number | boolean | null | Record<string, unknown>;

export const PROFILE_VERSION = 1;

export interface ProfileAccount {
	mid?: string;
	displayName?: string;
	statusMessage?: string;
}

export interface ProfileLogin {
	method: "qr" | "password" | "token";
	at: string;
}

export interface ProfileFile {
	version: number;
	name: string;
	/** Display label set with `line account rename --label`. */
	label?: string;
	createdAt: string;
	updatedAt: string;
	device: string;
	appVersion?: string;
	endpoint?: string;
	authToken?: string;
	account?: ProfileAccount;
	/** Last successfully fetched LINE profile, used when --check-session is off. */
	profile?: Record<string, unknown>;
	profileUpdatedAt?: string;
	login?: ProfileLogin;
	storage: Record<string, StorageValue>;
	[key: string]: unknown;
}

export interface ProfileSummary {
	name: string;
	label?: string;
	path: string;
	device?: string;
	appVersion?: string;
	endpoint?: string;
	authToken: boolean;
	profileCached: boolean;
	profileUpdatedAt?: string;
	mid?: string;
	displayName?: string;
	createdAt?: string;
	updatedAt?: string;
	login?: ProfileLogin;
}

function ensureObject(value: unknown, path: string): Record<string, unknown> {
	if (!value || typeof value !== "object" || Array.isArray(value)) {
		throw new CliError("PROFILE_INVALID", `Profile is not a JSON object: ${path}`);
	}
	return value as Record<string, unknown>;
}

function ensureStorage(value: unknown, path: string): Record<string, StorageValue> {
	if (value === undefined) return {};
	if (!value || typeof value !== "object" || Array.isArray(value)) {
		throw new CliError("PROFILE_INVALID", `Profile storage is not an object: ${path}`);
	}
	return value as Record<string, StorageValue>;
}

function tokenExpiry(storage: Record<string, StorageValue>): {
	expiresAt: string | null;
	expired: boolean | null;
} {
	const raw = storage.expire;
	const value = typeof raw === "string" ? Number(raw) : typeof raw === "number" ? raw : NaN;
	if (!Number.isFinite(value) || value <= 0) return { expiresAt: null, expired: null };
	// LINE stores epoch seconds; also accept epoch milliseconds.
	const milliseconds = value < 1e12 ? value * 1000 : value;
	const date = new Date(milliseconds);
	if (Number.isNaN(date.getTime())) return { expiresAt: null, expired: null };
	return { expiresAt: date.toISOString(), expired: Date.now() >= milliseconds };
}

export class ProfileStore {
	readonly path: string;
	readonly name: string;
	data: ProfileFile;
	#chain: Promise<void> = Promise.resolve();
	#lastError: unknown;

	private constructor(path: string, name: string, data: ProfileFile) {
		this.path = path;
		this.name = name;
		this.data = data;
	}

	static async open(
		path: string,
		options: { create?: boolean; name?: string } = {},
	): Promise<ProfileStore> {
		const now = new Date().toISOString();
		let data: ProfileFile;
		try {
			const text = await readFile(path, "utf8");
			const raw = ensureObject(JSON.parse(text), path);
			const storage = ensureStorage(raw.storage, path);
			data = {
				...raw,
				version: typeof raw.version === "number" ? raw.version : PROFILE_VERSION,
				name: typeof raw.name === "string" ? raw.name : (options.name ?? "default"),
				label: typeof raw.label === "string" ? raw.label : undefined,
				createdAt: typeof raw.createdAt === "string" ? raw.createdAt : now,
				updatedAt: typeof raw.updatedAt === "string" ? raw.updatedAt : now,
				device: typeof raw.device === "string" ? raw.device : "ANDROIDSECONDARY",
				authToken: typeof raw.authToken === "string" ? raw.authToken : undefined,
				storage,
			} as ProfileFile;
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
				if (error instanceof CliError) throw error;
				throw new CliError("PROFILE_INVALID", `Could not read profile: ${path}`, {
					cause: error,
				});
			}
			if (!options.create) {
				throw new CliError("PROFILE_NOT_FOUND", `Profile not found: ${path}`, {
					details: { path, hint: "Run `line auth login` first." },
				});
			}
			data = {
				version: PROFILE_VERSION,
				name: options.name ?? "default",
				createdAt: now,
				updatedAt: now,
				device: "ANDROIDSECONDARY",
				storage: {},
			};
		}
		return new ProfileStore(path, data.name, data);
	}

	#scheduleWrite(): Promise<void> {
		const snapshot = JSON.stringify(this.data, null, "\t");
		const run = this.#chain.then(async () => {
			const directory = dirname(this.path);
			await mkdir(directory, { recursive: true, mode: 0o700 });
			const temporary = join(directory, `.${this.name}.${process.pid}.${randomUUID()}.tmp`);
			await writeFile(temporary, `${snapshot}\n`, { encoding: "utf8", mode: 0o600 });
			await rename(temporary, this.path);
			await chmod(this.path, 0o600).catch(() => {});
		});
		this.#chain = run.catch((error) => {
			this.#lastError = error;
		});
		return run;
	}

	async save(): Promise<void> {
		this.data.updatedAt = new Date().toISOString();
		await this.#scheduleWrite();
	}

	async flush(): Promise<void> {
		await this.#chain;
		if (this.#lastError) {
			const error = this.#lastError;
			this.#lastError = undefined;
			throw new CliError("INTERNAL", `Could not write profile: ${this.path}`, {
				cause: error,
			});
		}
	}

	setLabel(label: string | undefined): Promise<void> {
		this.data.label = label?.trim() || undefined;
		return this.save();
	}

	setAuthToken(token: string): Promise<void> {
		this.data.authToken = token;
		return this.save();
	}

	setAccount(account: ProfileAccount): Promise<void> {
		this.data.account = { ...this.data.account, ...account };
		return this.save();
	}

	/** Cache the full profile so non-checking commands can work offline. */
	setCachedProfile(profile: Record<string, unknown>, account?: ProfileAccount): Promise<void> {
		this.data.profile = serialize(profile) as Record<string, unknown>;
		this.data.profileUpdatedAt = new Date().toISOString();
		if (account) this.data.account = { ...this.data.account, ...account };
		return this.save();
	}

	setLogin(method: ProfileLogin["method"]): Promise<void> {
		this.data.login = { method, at: new Date().toISOString() };
		return this.save();
	}

	setDevice(device: string, appVersion?: string): Promise<void> {
		this.data.device = device;
		if (appVersion) this.data.appVersion = appVersion;
		return this.save();
	}

	getStorage(key: string): StorageValue | undefined {
		return this.data.storage[key];
	}

	async setStorage(key: string, value: StorageValue): Promise<void> {
		this.data.storage[key] = value;
		await this.save();
	}

	async deleteStorage(key: string): Promise<void> {
		delete this.data.storage[key];
		await this.save();
	}

	async clearStorage(): Promise<void> {
		this.data.storage = {};
		await this.save();
	}

	get authToken(): string | undefined {
		return this.data.authToken;
	}

	tokenExpiry(): { expiresAt: string | null; expired: boolean | null } {
		return tokenExpiry(this.data.storage);
	}

	summary(): ProfileSummary {
		return {
			name: this.data.name,
			label: this.data.label,
			path: this.path,
			device: this.data.device,
			appVersion: this.data.appVersion,
			endpoint: this.data.endpoint,
			authToken: Boolean(this.data.authToken),
			profileCached: Boolean(this.data.profile),
			profileUpdatedAt: this.data.profileUpdatedAt,
			mid: this.data.account?.mid,
			displayName: this.data.account?.displayName,
			createdAt: this.data.createdAt,
			updatedAt: this.data.updatedAt,
			login: this.data.login,
		};
	}

	async delete(): Promise<void> {
		await rm(this.path, { force: true });
	}
}

export interface ProfileListEntry extends ProfileSummary {
	file: string;
	error?: string;
}

export async function listProfiles(
	env: NodeJS.ProcessEnv = process.env,
): Promise<{ home: string; profiles: ProfileListEntry[] }> {
	const home = linejsHome(env);
	let files: string[];
	try {
		files = await readdir(home);
	} catch (error) {
		if ((error as NodeJS.ErrnoException).code === "ENOENT") {
			return { home, profiles: [] };
		}
		throw error;
	}
	const profiles: ProfileListEntry[] = [];
	for (const file of files.filter((entry) => entry.endsWith(".json")).sort()) {
		const path = join(home, file);
		try {
			const store = await ProfileStore.open(path, { name: file.slice(0, -5) });
			profiles.push({ ...store.summary(), file });
		} catch (error) {
			profiles.push({
				name: file.slice(0, -5),
				path,
				authToken: false,
				profileCached: false,
				file,
				error: error instanceof Error ? error.message : String(error),
			});
		}
	}
	return { home, profiles };
}

function namedProfilePath(
	name: string,
	env: NodeJS.ProcessEnv,
): { home: string; path: string; name: string } {
	const location = resolveProfileLocation(name, env);
	if (location.explicitPath) {
		throw new CliError("PROFILE_INVALID", `Account name must not be a path: ${name}`, {
			details: { hint: "Use a plain name; it maps to ~/.linejs/<name>.json." },
		});
	}
	return location;
}

/** Create an empty account profile (no login yet). Fails if it exists. */
export async function createProfile(
	name: string,
	options: { label?: string; device?: string } = {},
	env: NodeJS.ProcessEnv = process.env,
): Promise<ProfileSummary> {
	const location = namedProfilePath(name, env);
	try {
		await ProfileStore.open(location.path, { name: location.name });
		throw new CliError("PROFILE_EXISTS", `Account already exists: ${location.name}`, {
			details: { path: location.path },
		});
	} catch (error) {
		if (!(error instanceof CliError) || error.code !== "PROFILE_NOT_FOUND") throw error;
	}
	const store = await ProfileStore.open(location.path, { create: true, name: location.name });
	if (options.label) store.data.label = options.label;
	if (options.device) store.data.device = options.device;
	await store.save();
	await store.flush();
	return store.summary();
}

/**
 * Rename an account: moves ~/.linejs/<old>.json to <new>.json, keeping the
 * token, storage, and label. Passing the same name only updates the label.
 * The active selection follows the rename.
 */
export async function renameProfile(
	oldName: string,
	newName: string,
	options: { label?: string } = {},
	env: NodeJS.ProcessEnv = process.env,
): Promise<ProfileSummary> {
	const from = namedProfilePath(oldName, env);
	const to = namedProfilePath(newName, env);
	const store = await ProfileStore.open(from.path, { name: from.name });
	if (from.path !== to.path) {
		try {
			await ProfileStore.open(to.path, { name: to.name });
			throw new CliError("PROFILE_EXISTS", `Account already exists: ${to.name}`, {
				details: { path: to.path },
			});
		} catch (error) {
			if (!(error instanceof CliError) || error.code !== "PROFILE_NOT_FOUND") throw error;
		}
		await store.flush();
		await rename(from.path, to.path);
	}
	const moved = await ProfileStore.open(to.path, { name: to.name });
	moved.data.name = to.name;
	if (options.label !== undefined) moved.data.label = options.label.trim() || undefined;
	await moved.save();
	await moved.flush();
	const selected = await readFile(activeProfilePath(from.home), "utf8")
		.then((text) => text.trim())
		.catch(() => undefined);
	if (selected === from.name && from.name !== to.name) {
		await setActiveProfile(to.name, env);
	}
	return moved.summary();
}

/** Delete an account profile file. Clears the active selection if needed. */
export async function deleteProfile(
	name: string,
	env: NodeJS.ProcessEnv = process.env,
): Promise<ProfileSummary> {
	const location = namedProfilePath(name, env);
	const store = await ProfileStore.open(location.path, { name: location.name });
	const summary = store.summary();
	await store.delete();
	if (readActiveProfileName(location.home) === undefined) {
		await rm(activeProfilePath(location.home), { force: true });
	}
	return summary;
}

/** Select the account used when neither --profile nor LINEJS_PROFILE is set. */
export async function setActiveProfile(
	name: string,
	env: NodeJS.ProcessEnv = process.env,
): Promise<ProfileSummary> {
	const location = namedProfilePath(name, env);
	const store = await ProfileStore.open(location.path, { name: location.name });
	await mkdir(location.home, { recursive: true, mode: 0o700 });
	await writeFile(activeProfilePath(location.home), `${location.name}\n`, {
		encoding: "utf8",
		mode: 0o600,
	});
	return store.summary();
}

export function getActiveProfileName(env: NodeJS.ProcessEnv = process.env): string | undefined {
	return readActiveProfileName(linejsHome(env));
}
