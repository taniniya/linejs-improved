import { test } from "vite-plus/test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { resolveProfileLocation } from "../src/paths.ts";
import {
	createProfile,
	deleteProfile,
	getActiveProfileName,
	listProfiles,
	ProfileStore,
	renameProfile,
	setActiveProfile,
} from "../src/profile-store.ts";
import { findCommandByName } from "../src/registry.ts";

async function tempHome(): Promise<{ dir: string; env: NodeJS.ProcessEnv }> {
	const dir = await mkdtemp(join(tmpdir(), "linejs-cli-accounts-"));
	return { dir, env: { LINEJS_HOME: dir } as NodeJS.ProcessEnv };
}

test("account commands are registered", () => {
	for (const name of [
		"account list",
		"account add",
		"account use",
		"account current",
		"account rename",
		"account remove",
	]) {
		assert.ok(findCommandByName(name), name);
	}
});

test("create, switch, rename, and delete accounts", async () => {
	const { dir, env } = await tempHome();
	try {
		const work = await createProfile("work", { label: "Work" }, env);
		assert.equal(work.label, "Work");
		assert.equal(work.authToken, false);
		await assert.rejects(createProfile("work", {}, env), /already exists/);
		await assert.rejects(createProfile("./evil", {}, env), /must not be a path/);

		const store = await ProfileStore.open(join(dir, "work.json"), { name: "work" });
		await store.setAuthToken("secret-token");
		await store.setStorage("e2eeKeys:1", "secret-key");
		await store.setAccount({ mid: "u123", displayName: "Worker" });
		await store.flush();

		await createProfile("default", {}, env);
		assert.equal(getActiveProfileName(env), undefined);
		assert.equal(resolveProfileLocation(undefined, env).name, "default");

		await setActiveProfile("work", env);
		assert.equal(getActiveProfileName(env), "work");
		assert.equal(resolveProfileLocation(undefined, env).name, "work");
		// Explicit --profile and LINEJS_PROFILE still win over the selection.
		assert.equal(resolveProfileLocation("default", env).name, "default");
		assert.equal(
			resolveProfileLocation(undefined, { ...env, LINEJS_PROFILE: "default" }).name,
			"default",
		);

		const { profiles } = await listProfiles(env);
		assert.deepEqual(
			profiles.map((profile) => profile.name),
			["default", "work"],
		);
		const serialized = JSON.stringify(profiles);
		assert.equal(serialized.includes("secret-token"), false);
		assert.equal(serialized.includes("secret-key"), false);

		const renamed = await renameProfile("work", "job", { label: "Job" }, env);
		assert.equal(renamed.name, "job");
		assert.equal(renamed.label, "Job");
		assert.equal(renamed.mid, "u123");
		assert.equal(getActiveProfileName(env), "job");
		const moved = await ProfileStore.open(join(dir, "job.json"), { name: "job" });
		assert.equal(moved.authToken, "secret-token");
		assert.equal(moved.getStorage("e2eeKeys:1"), "secret-key");

		await deleteProfile("job", env);
		assert.equal(getActiveProfileName(env), undefined);
		assert.equal(resolveProfileLocation(undefined, env).name, "default");
		assert.deepEqual(
			(await listProfiles(env)).profiles.map((profile) => profile.name),
			["default"],
		);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("existing single profile keeps working without an active selection", async () => {
	const { dir, env } = await tempHome();
	try {
		const store = await ProfileStore.open(join(dir, "default.json"), {
			create: true,
			name: "default",
		});
		await store.setAuthToken("token");
		await store.flush();
		assert.equal(resolveProfileLocation(undefined, env).path, join(dir, "default.json"));
		const text = await readFile(join(dir, "default.json"), "utf8");
		assert.match(text, /"authToken": "token"/);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});
