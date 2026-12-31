import { assert, test } from "vite-plus/test";
import { assertRejects } from "../../../test/assert.ts";
import { MemoryStorage } from "../../../base/storage/mod.ts";
import { AccountManager, NamespacedStorage } from "./mod.ts";

function manager(storage = new MemoryStorage()): AccountManager {
	return new AccountManager({ storage, init: { device: "ANDROIDSECONDARY" } });
}

test("namespaced storage isolates keys and clears dynamic keys", async () => {
	const root = new MemoryStorage();
	const a = new NamespacedStorage(root, "a");
	const b = new NamespacedStorage(root, "b");
	await a.set("refreshToken", "token-a");
	await b.set("refreshToken", "token-b");
	await a.set("cert:me@example.com", "cert-a");
	await a.set("e2eeKeys:123", "key-a");
	assert.equal(await a.get("refreshToken"), "token-a");
	assert.equal(await b.get("refreshToken"), "token-b");
	assert.deepEqual((await a.keys()).sort(), [
		"cert:me@example.com",
		"e2eeKeys:123",
		"refreshToken",
	]);
	await a.clear();
	assert.equal(await a.get("refreshToken"), undefined);
	assert.equal(await a.get("cert:me@example.com"), undefined);
	assert.equal(await b.get("refreshToken"), "token-b");
	const migrated = new MemoryStorage();
	await b.migrate(migrated);
	assert.equal(await migrated.get("refreshToken"), "token-b");
});

test("add, rename, switch, and remove accounts", async () => {
	const accounts = manager();
	const events: string[] = [];
	accounts.on("account:added", (account) => events.push(`added:${account.id}`));
	accounts.on("account:active", (account) => events.push(`active:${account.id}`));
	accounts.on("account:removed", (account) => events.push(`removed:${account.id}`));

	const initial = await accounts.listAccounts();
	assert.deepEqual(
		initial.map((account) => account.id),
		["default"],
	);
	assert.equal(initial[0]?.active, true);
	assert.equal(initial[0]?.loggedIn, false);

	const work = await accounts.addAccount({ id: "work", label: "Work" });
	assert.equal(work.label, "Work");
	await assertRejects(() => accounts.addAccount({ id: "work" }), /already exists/);
	await assertRejects(() => accounts.addAccount({ id: "../evil" }), /Invalid account id/);

	const renamed = await accounts.renameAccount("work", "Job");
	assert.equal(renamed.label, "Job");

	await accounts.setActive("work");
	assert.equal(await accounts.getActiveId(), "work");
	const listed = await accounts.listAccounts();
	assert.equal(listed.find((account) => account.id === "work")?.active, true);
	assert.equal(listed.find((account) => account.id === "default")?.active, false);

	await accounts.removeAccount("work");
	assert.equal(await accounts.getActiveId(), "default");
	assert.deepEqual(
		(await accounts.listAccounts()).map((account) => account.id),
		["default"],
	);
	assert.deepEqual(events, ["added:work", "active:work", "removed:work"]);
});

test("legacy single-account storage is adopted into the default account", async () => {
	const root = new MemoryStorage();
	await root.set("refreshToken", "legacy-refresh");
	await root.set("expire", 1893456000);
	await root.set("cert:me@example.com", "legacy-cert");
	await root.set("e2eeKeys:42", "legacy-key");

	const accounts = manager(root);
	const listed = await accounts.listAccounts();
	assert.equal(listed.length, 1);
	assert.equal(listed[0]?.id, "default");
	assert.equal(listed[0]?.loggedIn, true);

	const storage = await accounts.getStorage("default");
	assert.equal(await storage.get("refreshToken"), "legacy-refresh");
	assert.equal(await storage.get("cert:me@example.com"), "legacy-cert");
	assert.equal(await storage.get("e2eeKeys:42"), "legacy-key");
	// Adopted keys no longer sit un-namespaced in the root storage.
	assert.equal(await root.get("refreshToken"), undefined);
	assert.equal(await root.get("cert:me@example.com"), undefined);
});

test("clients are cached per account and keep separate sessions", async () => {
	const root = new MemoryStorage();
	const accounts = manager(root);
	await accounts.addAccount({ id: "work" });

	const mainStorage = await accounts.getStorage("default");
	const workStorage = await accounts.getStorage("work");
	await mainStorage.set("authToken", "token-main");
	await workStorage.set("authToken", "token-work");
	await mainStorage.set("e2eeKeys:1", "main-key");

	const main = await accounts.getClient("default");
	const work = await accounts.getClient("work");
	assert.notEqual(main, work);
	assert.equal(main.base.authToken, "token-main");
	assert.equal(work.base.authToken, "token-work");
	assert.equal(main.base.storage, mainStorage);
	assert.equal(work.base.storage, workStorage);
	assert.equal(await accounts.getClient("default"), main);

	const listed = await accounts.listAccounts();
	assert.equal(
		listed.every((account) => account.loggedIn && account.connected),
		true,
	);
	const serialized = JSON.stringify(listed);
	assert.equal(serialized.includes("token-main"), false);
	assert.equal(serialized.includes("token-work"), false);
	assert.equal(serialized.includes("main-key"), false);

	accounts.closeAccount("work");
	const afterClose = await accounts.listAccounts();
	assert.equal(afterClose.find((account) => account.id === "work")?.connected, false);
	assert.equal(afterClose.find((account) => account.id === "work")?.loggedIn, true);
});

test("device ids are stable per account and differ between accounts", async () => {
	const accounts = manager();
	await accounts.addAccount({ id: "work" });
	const main = await accounts.getDeviceId("default");
	assert.equal(await accounts.getDeviceId("default"), main);
	assert.notEqual(await accounts.getDeviceId("work"), main);
});

test("logout erases only that account's session", async () => {
	const accounts = manager();
	await accounts.addAccount({ id: "work" });
	await (await accounts.getStorage("default")).set("authToken", "token-main");
	await (await accounts.getStorage("work")).set("authToken", "token-work");
	await accounts.getClient("work");

	const summary = await accounts.logoutAccount("work");
	assert.equal(summary.loggedIn, false);
	assert.equal(summary.connected, false);
	const listed = await accounts.listAccounts();
	assert.equal(listed.find((account) => account.id === "default")?.loggedIn, true);
	assert.equal(listed.find((account) => account.id === "work")?.loggedIn, false);
});

test("registry survives a new manager over the same storage", async () => {
	const root = new MemoryStorage();
	const first = manager(root);
	await first.addAccount({ id: "work", label: "Work" });
	await first.setActive("work");
	await (await first.getStorage("work")).set("refreshToken", "token-work");

	const second = manager(root);
	assert.equal(await second.getActiveId(), "work");
	const listed = await second.listAccounts();
	assert.deepEqual(
		listed.map((account) => account.id),
		["default", "work"],
	);
	assert.equal(listed.find((account) => account.id === "work")?.label, "Work");
	assert.equal(listed.find((account) => account.id === "work")?.loggedIn, true);
});
