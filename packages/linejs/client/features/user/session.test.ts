import { assert, test } from "vite-plus/test";
import { checkSession, isAuthError } from "./session.ts";

function makeClient(opts: {
	authToken?: string;
	getProfile: () => Promise<unknown>;
	tryRefreshToken?: () => Promise<void>;
}) {
	return {
		base: {
			authToken: opts.authToken,
			talk: { getProfile: opts.getProfile },
			auth: { tryRefreshToken: opts.tryRefreshToken ?? (() => Promise.resolve()) },
		},
	} as never;
}

test("checkSession ok / no-token / error", async () => {
	const ok = await checkSession(
		makeClient({ authToken: "t", getProfile: async () => ({ mid: "u1" }) }),
	);
	assert.deepEqual(ok.status, "ok");
	const none = await checkSession(makeClient({ getProfile: async () => ({}) }));
	assert.deepEqual(none.status, "no-token");
	const err = await checkSession(
		makeClient({
			authToken: "t",
			getProfile: async () => {
				throw new Error("network down");
			},
		}),
	);
	assert.deepEqual(err.status, "error");
});

test("checkSession expired, then autoRefresh restores", async () => {
	let calls = 0;
	const client = makeClient({
		authToken: "t",
		getProfile: async () => {
			calls++;
			if (calls === 1) {
				throw Object.assign(new Error("failed"), {
					data: { code: "MUST_REFRESH_V3_TOKEN" },
				});
			}
			return { mid: "u1" };
		},
	});
	assert.deepEqual((await checkSession(client)).status, "expired");
	calls = 0;
	const refreshed = await checkSession(client, { autoRefresh: true });
	assert.deepEqual(refreshed.status, "ok");
	assert.deepEqual(refreshed.refreshed, true);
});

test("isAuthError classification", () => {
	assert.ok(isAuthError(new Error("NOT_AUTHORIZED_DEVICE")));
	assert.ok(isAuthError({ data: { code: "MUST_REFRESH_V3_TOKEN" } }));
	assert.ok(!isAuthError(new Error("socket hang up")));
	assert.ok(!isAuthError(undefined));
});
