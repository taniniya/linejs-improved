/**
 * Multi-account management.
 *
 * One {@link AccountManager} owns several accounts (profiles) on top of a
 * single {@link BaseStorage}. Every account gets its own namespaced storage,
 * so auth tokens, certificates, E2EE keys, the per-account device id, and
 * reqseq counters never mix between accounts. Clients are created lazily
 * per account and cached, which keeps several accounts signed in at the
 * same time in one process.
 *
 * Existing single-account storage is adopted on first use: keys that were
 * written without a namespace are moved into the `default` account.
 * @module
 */

import { BaseClient } from "../../../base/mod.ts";
import { TypedEventEmitter } from "../../../base/core/typed-event-emitter/index.ts";
import { BaseStorage, MemoryStorage, type Storage } from "../../../base/storage/mod.ts";
import { Client } from "../../client.ts";
import type { InitOptions } from "../../login.ts";

const REGISTRY_KEY = "accounts:registry";
const KEYS_INDEX = "__keys";
const ACCOUNT_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

/** Storage keys written by a single-account client before namespaces existed. */
const LEGACY_KEYS = ["authToken", "refreshToken", "expire", "qrCert", "reqseq"] as const;

export interface AccountRecord {
	id: string;
	label: string;
	createdAt: string;
	lastUsedAt?: string;
	mid?: string;
	displayName?: string;
}

/**
 * Public account state. Never carries tokens, certificates, or key
 * material; `loggedIn` only reports that a saved session exists.
 */
export interface AccountSummary extends AccountRecord {
	active: boolean;
	/** True when a saved auth/refresh token exists for this account. */
	loggedIn: boolean;
	/** True when a live client for this account is cached in memory. */
	connected: boolean;
}

export type AccountManagerEvents = {
	"account:added": (account: AccountSummary) => void;
	"account:removed": (account: AccountSummary) => void;
	"account:renamed": (account: AccountSummary) => void;
	"account:active": (account: AccountSummary) => void;
	"account:login": (account: AccountSummary) => void;
	"account:logout": (account: AccountSummary) => void;
};

export interface AccountManagerOptions {
	/**
	 * Root storage holding the account registry and every account's
	 * namespaced data. Defaults to a fresh {@link MemoryStorage}.
	 */
	storage?: BaseStorage;
	/**
	 * Client options shared by every account, or a factory receiving the
	 * account record. `storage` is always replaced with the account's own
	 * namespaced storage.
	 */
	init:
		| Omit<InitOptions, "storage">
		| ((
				account: AccountRecord,
		  ) => Omit<InitOptions, "storage"> | Promise<Omit<InitOptions, "storage">>);
	/** Id of the account adopted from legacy single-account storage. */
	defaultAccountId?: string;
}

export type AccountLoginOptions =
	| {
			method: "qr";
			onReceiveQRUrl(url: string): Promise<void> | void;
			onPincodeRequest(pin: string): void | Promise<void>;
			v3?: boolean;
	  }
	| {
			method: "password";
			email: string;
			password: string;
			pincode?: string;
			onPincodeRequest(pin: string): void | Promise<void>;
	  }
	| { method: "token"; authToken: string }
	| { method: "restore" };

interface Registry {
	version: 1;
	activeId?: string;
	accounts: AccountRecord[];
}

function assertAccountId(id: string): void {
	if (!ACCOUNT_ID_PATTERN.test(id)) {
		throw new Error(
			`Invalid account id: ${JSON.stringify(id)} (expected 1-64 chars of A-Z, a-z, 0-9, ".", "_", "-")`,
		);
	}
}

function randomDeviceId(): string {
	const bytes = new Uint8Array(32);
	globalThis.crypto.getRandomValues(bytes);
	let binary = "";
	for (const byte of bytes) binary += String.fromCharCode(byte);
	return btoa(binary);
}

/**
 * A {@link BaseStorage} view restricted to one account namespace.
 *
 * Keys are stored as `account:<id>:<key>` in the root storage. An index of
 * written keys is kept inside the namespace so `clear()` and `migrate()`
 * also cover dynamic keys such as `cert:<email>` and `e2eeKeys:<keyId>`.
 */
export class NamespacedStorage extends BaseStorage {
	readonly accountId: string;
	#root: BaseStorage;
	#prefix: string;
	#chain: Promise<unknown> = Promise.resolve();

	constructor(root: BaseStorage, accountId: string) {
		super();
		assertAccountId(accountId);
		this.#root = root;
		this.accountId = accountId;
		this.#prefix = `account:${accountId}:`;
	}

	#serialize<T>(run: () => Promise<T>): Promise<T> {
		const result = this.#chain.then(run, run);
		this.#chain = result.catch(() => {});
		return result;
	}

	async #readIndex(): Promise<string[]> {
		const raw = await this.#root.get(this.#prefix + KEYS_INDEX);
		if (typeof raw !== "string") return [];
		try {
			const parsed: unknown = JSON.parse(raw);
			return Array.isArray(parsed)
				? parsed.filter((key): key is string => typeof key === "string")
				: [];
		} catch {
			return [];
		}
	}

	async #writeIndex(keys: string[]): Promise<void> {
		await this.#root.set(this.#prefix + KEYS_INDEX, JSON.stringify(keys));
	}

	public set(key: Storage["Key"], value: Storage["Value"]): Promise<void> {
		return this.#serialize(async () => {
			await this.#root.set(this.#prefix + key, value);
			const keys = await this.#readIndex();
			if (!keys.includes(key)) {
				keys.push(key);
				await this.#writeIndex(keys);
			}
		});
	}

	public get(key: Storage["Key"]): Promise<Storage["Value"] | undefined> {
		return this.#serialize(() => this.#root.get(this.#prefix + key));
	}

	public delete(key: Storage["Key"]): Promise<void> {
		return this.#serialize(async () => {
			await this.#root.delete(this.#prefix + key);
			const keys = await this.#readIndex();
			if (keys.includes(key)) {
				await this.#writeIndex(keys.filter((entry) => entry !== key));
			}
		});
	}

	public clear(): Promise<void> {
		return this.#serialize(async () => {
			for (const key of await this.#readIndex()) {
				await this.#root.delete(this.#prefix + key);
			}
			await this.#root.delete(this.#prefix + KEYS_INDEX);
		});
	}

	public async migrate(storage: BaseStorage): Promise<void> {
		for (const key of await this.#serialize(() => this.#readIndex())) {
			const value = await this.get(key);
			if (value !== undefined) await storage.set(key, value);
		}
	}

	/** Keys currently held in this namespace (names only, no values). */
	public keys(): Promise<string[]> {
		return this.#serialize(() => this.#readIndex());
	}
}

export function createNamespacedStorage(root: BaseStorage, accountId: string): NamespacedStorage {
	return new NamespacedStorage(root, accountId);
}

interface CachedClient {
	client: Client;
	base: BaseClient;
	storage: NamespacedStorage;
}

export class AccountManager extends TypedEventEmitter<AccountManagerEvents> {
	#root: BaseStorage;
	#options: AccountManagerOptions;
	#registry?: Registry;
	#loading?: Promise<Registry>;
	#clients = new Map<string, CachedClient>();
	#storages = new Map<string, NamespacedStorage>();
	#chain: Promise<unknown> = Promise.resolve();

	constructor(options: AccountManagerOptions) {
		super();
		this.#options = options;
		this.#root = options.storage ?? new MemoryStorage();
	}

	#serialize<T>(run: () => Promise<T>): Promise<T> {
		const result = this.#chain.then(run, run);
		this.#chain = result.catch(() => {});
		return result;
	}

	async #load(): Promise<Registry> {
		if (this.#registry) return this.#registry;
		this.#loading ??= (async () => {
			const raw = await this.#root.get(REGISTRY_KEY);
			if (typeof raw === "string") {
				const parsed = JSON.parse(raw) as Registry;
				if (!parsed || !Array.isArray(parsed.accounts)) {
					throw new Error("Account registry is corrupted; refusing to overwrite it");
				}
				this.#registry = { version: 1, activeId: parsed.activeId, accounts: parsed.accounts };
				return this.#registry;
			}
			const registry: Registry = { version: 1, accounts: [] };
			this.#registry = registry;
			const fallbackId = this.#options.defaultAccountId ?? "default";
			assertAccountId(fallbackId);
			const record: AccountRecord = {
				id: fallbackId,
				label: fallbackId,
				createdAt: new Date().toISOString(),
			};
			registry.accounts.push(record);
			registry.activeId = fallbackId;
			await this.#adoptLegacyStorage(record.id);
			await this.#save();
			return registry;
		})();
		try {
			return await this.#loading;
		} catch (error) {
			this.#loading = undefined;
			this.#registry = undefined;
			throw error;
		}
	}

	/**
	 * Move pre-namespace single-account keys into the default account.
	 * Storages exposing `getAll()` (Memory/File) are enumerated fully so
	 * dynamic keys (`cert:<email>`, `e2eeKeys:<id>`, ...) move too; other
	 * storages fall back to the known fixed keys.
	 */
	async #adoptLegacyStorage(accountId: string): Promise<void> {
		const storage = this.#storageFor(accountId);
		const enumerable = this.#root as BaseStorage & {
			getAll?: () => Promise<Record<string, Storage["Value"]>> | Record<string, Storage["Value"]>;
		};
		let entries: [string, Storage["Value"]][] = [];
		if (typeof enumerable.getAll === "function") {
			const all = await enumerable.getAll();
			entries = Object.entries(all).filter(
				([key]) => key !== REGISTRY_KEY && !key.startsWith("account:"),
			);
		} else {
			for (const key of LEGACY_KEYS) {
				const value = await this.#root.get(key);
				if (value !== undefined) entries.push([key, value]);
			}
		}
		for (const [key, value] of entries) {
			await storage.set(key, value);
			await this.#root.delete(key);
		}
	}

	async #save(): Promise<void> {
		if (!this.#registry) return;
		await this.#root.set(REGISTRY_KEY, JSON.stringify(this.#registry));
	}

	#storageFor(id: string): NamespacedStorage {
		let storage = this.#storages.get(id);
		if (!storage) {
			storage = new NamespacedStorage(this.#root, id);
			this.#storages.set(id, storage);
		}
		return storage;
	}

	async #record(id: string): Promise<AccountRecord> {
		const registry = await this.#load();
		const record = registry.accounts.find((account) => account.id === id);
		if (!record) throw new Error(`Unknown account: ${id}`);
		return record;
	}

	async #summary(record: AccountRecord): Promise<AccountSummary> {
		const registry = await this.#load();
		const storage = this.#storageFor(record.id);
		const [authToken, refreshToken] = await Promise.all([
			storage.get("authToken"),
			storage.get("refreshToken"),
		]);
		const cached = this.#clients.get(record.id);
		return {
			...record,
			active: registry.activeId === record.id,
			loggedIn: Boolean(cached?.base.authToken ?? authToken ?? refreshToken),
			connected: Boolean(cached),
		};
	}

	/** List every account with its login state. Secrets are never included. */
	public async listAccounts(): Promise<AccountSummary[]> {
		const registry = await this.#load();
		return await Promise.all(registry.accounts.map((record) => this.#summary(record)));
	}

	public async getAccount(id: string): Promise<AccountSummary> {
		return await this.#summary(await this.#record(id));
	}

	/** Add an account. The id defaults to a generated `account-<n>`. */
	public addAccount(options: { id?: string; label?: string } = {}): Promise<AccountSummary> {
		return this.#serialize(async () => {
			const registry = await this.#load();
			let id = options.id;
			if (id === undefined) {
				let suffix = registry.accounts.length + 1;
				while (registry.accounts.some((account) => account.id === `account-${suffix}`)) {
					suffix += 1;
				}
				id = `account-${suffix}`;
			}
			assertAccountId(id);
			if (registry.accounts.some((account) => account.id === id)) {
				throw new Error(`Account already exists: ${id}`);
			}
			const record: AccountRecord = {
				id,
				label: options.label?.trim() || id,
				createdAt: new Date().toISOString(),
			};
			registry.accounts.push(record);
			registry.activeId ??= id;
			await this.#save();
			const summary = await this.#summary(record);
			this.emit("account:added", summary);
			return summary;
		});
	}

	/** Remove an account and erase all of its namespaced data. */
	public removeAccount(id: string): Promise<AccountSummary> {
		return this.#serialize(async () => {
			const registry = await this.#load();
			const record = await this.#record(id);
			const summary = await this.#summary(record);
			this.#clients.delete(id);
			await this.#storageFor(id).clear();
			this.#storages.delete(id);
			registry.accounts = registry.accounts.filter((account) => account.id !== id);
			if (registry.activeId === id) {
				registry.activeId = registry.accounts[0]?.id;
			}
			await this.#save();
			this.emit("account:removed", summary);
			return summary;
		});
	}

	/** Change an account's display label. The id (and its data) stays. */
	public renameAccount(id: string, label: string): Promise<AccountSummary> {
		return this.#serialize(async () => {
			const record = await this.#record(id);
			const trimmed = label.trim();
			if (!trimmed) throw new Error("Account label must not be empty");
			record.label = trimmed;
			await this.#save();
			const summary = await this.#summary(record);
			this.emit("account:renamed", summary);
			return summary;
		});
	}

	/** Switch the active account. Other accounts stay signed in. */
	public setActive(id: string): Promise<AccountSummary> {
		return this.#serialize(async () => {
			const registry = await this.#load();
			const record = await this.#record(id);
			registry.activeId = id;
			record.lastUsedAt = new Date().toISOString();
			await this.#save();
			const summary = await this.#summary(record);
			this.emit("account:active", summary);
			return summary;
		});
	}

	public async getActiveId(): Promise<string | undefined> {
		return (await this.#load()).activeId;
	}

	public async getActiveAccount(): Promise<AccountSummary | undefined> {
		const id = await this.getActiveId();
		return id === undefined ? undefined : await this.getAccount(id);
	}

	/** The account's own storage; safe to hand to other LINEJS pieces. */
	public async getStorage(id: string): Promise<NamespacedStorage> {
		await this.#record(id);
		return this.#storageFor(id);
	}

	/**
	 * Stable per-account device id, generated once and kept in the
	 * account namespace. Pass it to call transports that accept a
	 * `deviceId` so each account presents its own installation identity.
	 */
	public async getDeviceId(id: string): Promise<string> {
		const storage = await this.getStorage(id);
		const existing = await storage.get("deviceId");
		if (typeof existing === "string" && existing) return existing;
		const deviceId = randomDeviceId();
		await storage.set("deviceId", deviceId);
		return deviceId;
	}

	async #createClient(record: AccountRecord): Promise<CachedClient> {
		const storage = this.#storageFor(record.id);
		const init =
			typeof this.#options.init === "function"
				? await this.#options.init({ ...record })
				: this.#options.init;
		const base = new BaseClient({
			fetch: init.fetch,
			device: init.device,
			version: init.version,
			endpoint: init.endpoint,
			storage,
			legy: init.legy,
			e2eeKeyBackup: init.e2eeKeyBackup,
		});
		base.on("update:authtoken", (token) => {
			void storage.set("authToken", token).catch(() => {});
		});
		base.on("ready", (profile) => {
			record.mid = profile.mid;
			record.displayName = profile.displayName;
			record.lastUsedAt = new Date().toISOString();
			void this.#save().catch(() => {});
		});
		const savedToken = await storage.get("authToken");
		if (typeof savedToken === "string" && savedToken) {
			base.authToken = savedToken;
		}
		const cached: CachedClient = { client: new Client(base), base, storage };
		this.#clients.set(record.id, cached);
		return cached;
	}

	/**
	 * Get the account's client, creating and caching it on first use.
	 * A saved auth token is restored onto the client without a network
	 * request; call {@link AccountManager.loginAccount} with
	 * `{ method: "restore" }` to verify it against the server.
	 */
	public async getClient(id: string): Promise<Client> {
		const record = await this.#record(id);
		const cached = this.#clients.get(id) ?? (await this.#createClient(record));
		return cached.client;
	}

	public async getActiveClient(): Promise<Client> {
		const id = await this.getActiveId();
		if (id === undefined) throw new Error("No active account");
		return await this.getClient(id);
	}

	/**
	 * Sign an account in (QR, password, token, or restoring the saved
	 * session). Other accounts keep their own clients and sessions.
	 */
	public async loginAccount(id: string, options: AccountLoginOptions): Promise<Client> {
		const record = await this.#record(id);
		const cached = this.#clients.get(id) ?? (await this.#createClient(record));
		const { base, storage } = cached;
		if (options.method === "qr") {
			const onQr = (url: string) => void options.onReceiveQRUrl(url);
			const onPin = (pin: string) => void options.onPincodeRequest(pin);
			base.on("qrcall", onQr);
			base.on("pincall", onPin);
			try {
				await base.loginProcess.withQrCode({ v3: options.v3 });
			} finally {
				base.off("qrcall", onQr);
				base.off("pincall", onPin);
			}
		} else if (options.method === "password") {
			const onPin = (pin: string) => void options.onPincodeRequest(pin);
			base.on("pincall", onPin);
			try {
				await base.loginProcess.withPassword({
					email: options.email,
					password: options.password,
					pincode: options.pincode,
				});
			} finally {
				base.off("pincall", onPin);
			}
		} else if (options.method === "token") {
			await base.loginProcess.login({ authToken: options.authToken, skipCheck: true });
		} else {
			const savedToken = await storage.get("authToken");
			if (typeof savedToken !== "string" || !savedToken) {
				throw new Error(`Account ${id} has no saved session to restore`);
			}
			base.authToken = savedToken;
		}
		await base.loginProcess.ready();
		if (base.authToken) await storage.set("authToken", base.authToken);
		record.lastUsedAt = new Date().toISOString();
		await this.#save();
		this.emit("account:login", await this.#summary(record));
		return cached.client;
	}

	/** Drop the cached client. The saved session is kept. */
	public closeAccount(id: string): void {
		this.#clients.delete(id);
	}

	public closeAll(): void {
		this.#clients.clear();
	}

	/**
	 * Erase the account's saved session (tokens, certificates, E2EE keys,
	 * device id) while keeping the account entry itself.
	 */
	public logoutAccount(id: string): Promise<AccountSummary> {
		return this.#serialize(async () => {
			const record = await this.#record(id);
			this.#clients.delete(id);
			await this.#storageFor(id).clear();
			record.mid = undefined;
			record.displayName = undefined;
			await this.#save();
			const summary = await this.#summary(record);
			this.emit("account:logout", summary);
			return summary;
		});
	}
}

export function createAccountManager(options: AccountManagerOptions): AccountManager {
	return new AccountManager(options);
}
