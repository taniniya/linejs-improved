import type * as line from "@evex-dev/linejs-types";
import type { Client } from "../../mod.ts";

export type SessionStatus = "ok" | "expired" | "no-token" | "error";

export interface SessionCheckResult {
	status: SessionStatus;
	/** Own profile, present when `status` is `"ok"`. */
	profile?: line.Profile;
	/** The failure, present when `status` is `"expired"` or `"error"`. */
	error?: unknown;
	/** True when an automatic token refresh restored the session. */
	refreshed?: boolean;
}

const AUTH_ERROR_PATTERN =
	/NOT_AUTHORIZED|MUST_REFRESH|AUTHENTICATION|INVALID.*TOKEN|TOKEN.*(EXPIRED|INVALID)|UNAUTHORIZED|\b401\b/i;

/** Whether an error looks like an expired/invalid auth token. */
export function isAuthError(error: unknown): boolean {
	if (!error) return false;
	const e = error as { message?: unknown; data?: { code?: unknown } };
	const code = typeof e.data?.code === "string" ? e.data.code : "";
	const message = typeof e.message === "string" ? e.message : String(error);
	return AUTH_ERROR_PATTERN.test(code) || AUTH_ERROR_PATTERN.test(message);
}

/**
 * Checks whether the current auth token still works by fetching the own
 * profile. With `autoRefresh`, an expired token first goes through the
 * refresh-token flow and is checked again.
 */
export async function checkSession(
	client: Client,
	options: { autoRefresh?: boolean } = {},
): Promise<SessionCheckResult> {
	if (!client.base.authToken) return { status: "no-token" };
	try {
		const profile = await client.base.talk.getProfile();
		return { status: "ok", profile };
	} catch (error) {
		if (!isAuthError(error)) return { status: "error", error };
		if (!options.autoRefresh) return { status: "expired", error };
	}
	try {
		await client.base.auth.tryRefreshToken();
		const profile = await client.base.talk.getProfile();
		return { status: "ok", profile, refreshed: true };
	} catch (error) {
		return { status: "expired", error };
	}
}

export interface WatchSessionOptions {
	/** Check interval in milliseconds. @default 300_000 */
	intervalMs?: number;
	/** Try the refresh-token flow before reporting expiry. @default true */
	autoRefresh?: boolean;
	/** Called once per transition into the expired state. */
	onExpired?: (result: SessionCheckResult) => void;
	/** Called on every check, including healthy ones. */
	onCheck?: (result: SessionCheckResult) => void;
}

/**
 * Periodically checks the session and reports expiry (after an optional
 * automatic refresh attempt). Returns a function that stops watching.
 * The timer is unref'd where supported so it never keeps a process
 * alive on its own.
 */
export function watchSession(client: Client, options: WatchSessionOptions = {}): () => void {
	const intervalMs = options.intervalMs ?? 300_000;
	let stopped = false;
	let wasExpired = false;
	let timer: ReturnType<typeof setTimeout> | undefined;
	const tick = async () => {
		if (stopped) return;
		const result = await checkSession(client, {
			autoRefresh: options.autoRefresh ?? true,
		}).catch((error): SessionCheckResult => ({ status: "error", error }));
		if (stopped) return;
		options.onCheck?.(result);
		const expired = result.status === "expired" || result.status === "no-token";
		if (expired && !wasExpired) options.onExpired?.(result);
		wasExpired = expired;
		timer = setTimeout(tick, intervalMs);
		(timer as { unref?: () => void }).unref?.();
	};
	timer = setTimeout(tick, intervalMs);
	(timer as { unref?: () => void }).unref?.();
	return () => {
		stopped = true;
		if (timer) clearTimeout(timer);
	};
}
