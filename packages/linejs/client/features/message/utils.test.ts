import { assert, test } from "vite-plus/test";
import { resolveSendText } from "./utils.ts";

test("resolveSendText passes plain text through", () => {
	assert.deepEqual(resolveSendText({ text: "hi" }), {
		text: "hi",
		contentMetadata: undefined,
	});
});

test("resolveSendText prepends mentions with metadata ranges", () => {
	const resolved = resolveSendText({
		text: "hello",
		mentions: [{ mid: "u123", label: "Alice" }, { all: true }],
	});
	assert.deepEqual(resolved.text, "@Alice @All hello");
	const mention = JSON.parse(resolved.contentMetadata!.MENTION);
	assert.deepEqual(mention.MENTIONEES, [
		{ S: "0", E: "7", M: "u123" },
		{ S: "7", E: "12", A: "1" },
	]);
});

test("resolveSendText decorations replace text and keep other metadata", () => {
	const resolved = resolveSendText({
		text: "ignored",
		contentMetadata: { KEEP: "1" },
		decorations: [{ text: "@Bob ", mention: { mid: "u9" } }, { text: "yo" }],
	});
	assert.deepEqual(resolved.text, "@Bob yo");
	assert.deepEqual(resolved.contentMetadata!.KEEP, "1");
	assert.ok(resolved.contentMetadata!.MENTION);
});
