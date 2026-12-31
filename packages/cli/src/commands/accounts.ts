import type { CommandSpec } from "../command.ts";
import { CliError } from "../errors.ts";
import {
	createProfile,
	deleteProfile,
	getActiveProfileName,
	listProfiles,
	renameProfile,
	setActiveProfile,
	type ProfileSummary,
} from "../profile-store.ts";
import { YES_OPTION } from "./shared.ts";

function accountLine(summary: ProfileSummary, active: boolean): string {
	const label = summary.label ? ` (${summary.label})` : "";
	const account = summary.displayName
		? `${summary.displayName}${summary.mid ? ` (${summary.mid})` : ""}`
		: (summary.mid ?? "not signed in");
	return `${active ? "*" : " "} ${summary.name}${label}  ${account}  token=${summary.authToken ? "yes" : "no"}`;
}

const listCommand: CommandSpec = {
	name: "account list",
	summary: "List accounts (profiles) and show which one is active.",
	description:
		"Each account is one ~/.linejs/<name>.json profile with its own token, certificates, and E2EE keys. Secrets are never printed. Also available through the MCP execute tool.",
	category: "Account",
	examples: ["line account list", "line account list --json"],
	auth: false,
	async run(context) {
		const { home, profiles } = await listProfiles(context.settings.env);
		const active = getActiveProfileName(context.settings.env);
		return {
			home,
			active: active ?? null,
			selected: context.settings.profile.name,
			accounts: profiles.map((profile) => ({
				...profile,
				active: profile.name === active,
			})),
		};
	},
	format(value) {
		const result = value as {
			home: string;
			active: string | null;
			accounts: (ProfileSummary & { active: boolean; error?: string })[];
		};
		if (!result.accounts.length) {
			return `No accounts in ${result.home}. Run \`line auth login\` to create one.`;
		}
		const lines = [`Accounts in ${result.home} (* = active):`, ""];
		for (const account of result.accounts) {
			lines.push(accountLine(account, account.active));
			if (account.error) lines.push(`    ! ${account.error}`);
		}
		return lines.join("\n");
	},
};

const addCommand: CommandSpec = {
	name: "account add",
	summary: "Create a new empty account profile.",
	description:
		"Creates ~/.linejs/<name>.json without signing in. Sign in afterwards with `line auth login --profile <name> --force`.",
	category: "Account",
	args: [{ name: "name", description: "Account name.", required: true }],
	options: [
		{ name: "label", type: "string", valueName: "text", description: "Display label." },
		{
			name: "use",
			type: "boolean",
			description: "Make the new account the active one.",
		},
	],
	examples: ['line account add work --label "Work account" --use'],
	auth: false,
	async run(context) {
		const name = context.requireArg(0, "name");
		const summary = await createProfile(
			name,
			{ label: context.getString("label"), device: context.settings.device },
			context.settings.env,
		);
		if (context.getBool("use")) {
			await setActiveProfile(summary.name, context.settings.env);
		}
		return {
			ok: true,
			account: summary,
			active: getActiveProfileName(context.settings.env) ?? null,
			hint: `Run \`line auth login --profile ${summary.name} --force\` to sign in.`,
		};
	},
	format(value) {
		const result = value as { account: ProfileSummary; active: string | null; hint: string };
		return [
			`Created account ${result.account.name} (${result.account.path})`,
			...(result.active === result.account.name ? ["It is now the active account."] : []),
			result.hint,
		].join("\n");
	},
};

const useCommand: CommandSpec = {
	name: "account use",
	summary: "Switch the active account.",
	description:
		"Stores the selection in ~/.linejs/active. It applies when neither --profile nor LINEJS_PROFILE is given; those still win.",
	category: "Account",
	args: [{ name: "name", description: "Account name.", required: true }],
	examples: ["line account use work", "line account use default"],
	auth: false,
	async run(context) {
		const summary = await setActiveProfile(context.requireArg(0, "name"), context.settings.env);
		return { ok: true, active: summary.name, account: summary };
	},
	format(value) {
		const result = value as { account: ProfileSummary };
		return `Active account: ${accountLine(result.account, true).trim()}`;
	},
};

const currentCommand: CommandSpec = {
	name: "account current",
	summary: "Show the account this invocation resolves to.",
	category: "Account",
	examples: ["line account current", "line --profile work account current"],
	auth: false,
	async run(context) {
		const { profiles } = await listProfiles(context.settings.env);
		const selected = context.settings.profile;
		const match = profiles.find((profile) => profile.path === selected.path);
		return {
			name: selected.name,
			path: selected.path,
			explicitPath: selected.explicitPath,
			active: getActiveProfileName(context.settings.env) ?? null,
			account: match ?? null,
		};
	},
	format(value) {
		const result = value as {
			name: string;
			path: string;
			account: (ProfileSummary & { error?: string }) | null;
		};
		const lines = [`Account: ${result.name} (${result.path})`];
		if (result.account) {
			lines.push(accountLine(result.account, false).trim());
		} else {
			lines.push("Profile file does not exist yet. Run `line auth login` to create it.");
		}
		return lines.join("\n");
	},
};

const renameCommand: CommandSpec = {
	name: "account rename",
	summary: "Rename an account or change its label.",
	description:
		"Moves the profile file, keeping its token, storage, and E2EE keys. Renaming to the same name only updates --label.",
	category: "Account",
	args: [
		{ name: "old", description: "Current account name.", required: true },
		{ name: "new", description: "New account name.", required: true },
	],
	options: [{ name: "label", type: "string", valueName: "text", description: "Display label." }],
	examples: ["line account rename work job", 'line account rename work work --label "Job"'],
	auth: false,
	async run(context) {
		const summary = await renameProfile(
			context.requireArg(0, "old"),
			context.requireArg(1, "new"),
			{ label: context.has("label") ? (context.getString("label") ?? "") : undefined },
			context.settings.env,
		);
		return {
			ok: true,
			account: summary,
			active: getActiveProfileName(context.settings.env) ?? null,
		};
	},
	format(value) {
		const result = value as { account: ProfileSummary };
		return `Renamed account to ${result.account.name} (${result.account.path})`;
	},
};

const removeCommand: CommandSpec = {
	name: "account remove",
	summary: "Delete an account profile and its saved session.",
	category: "Account",
	args: [{ name: "name", description: "Account name.", required: true }],
	options: [YES_OPTION],
	examples: ["line account remove work --yes"],
	auth: false,
	async run(context) {
		const name = context.requireArg(0, "name");
		if (!context.getBool("yes")) {
			throw new CliError(
				"CONFIRMATION_REQUIRED",
				`This deletes the account profile "${name}" including its token and E2EE keys. Re-run with --yes.`,
				{ details: { name } },
			);
		}
		const summary = await deleteProfile(name, context.settings.env);
		return {
			ok: true,
			removed: summary,
			active: getActiveProfileName(context.settings.env) ?? null,
		};
	},
	format(value) {
		const result = value as { removed: ProfileSummary };
		return `Deleted account ${result.removed.name} (${result.removed.path})`;
	},
};

export const accountCommands: CommandSpec[] = [
	listCommand,
	addCommand,
	useCommand,
	currentCommand,
	renameCommand,
	removeCommand,
];
