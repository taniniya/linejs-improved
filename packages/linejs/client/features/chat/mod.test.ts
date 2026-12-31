import { assert, test } from "vite-plus/test";
import { Chat } from "./mod.ts";
import { classifyTalkEvent } from "./events.ts";

function makeClient() {
	const calls: { method: string; arg: unknown }[] = [];
	const record = (method: string, result: unknown) => (arg: unknown) => {
		calls.push({ method, arg });
		return Promise.resolve(result);
	};
	const client = {
		base: {
			getReqseq: () => Promise.resolve(7),
			talk: {
				reissueChatTicket: record("reissueChatTicket", { ticketId: "abc123" }),
				findChatByTicket: record("findChatByTicket", {
					chat: { chatMid: "c1", chatName: "g" },
				}),
				acceptChatInvitationByTicket: record("acceptChatInvitationByTicket", {}),
				cancelChatInvitation: record("cancelChatInvitation", {}),
				updateChat: record("updateChat", {}),
			},
		},
	} as never;
	return { client, calls };
}

test("Chat.getInviteUrl reissues ticket and builds URL", async () => {
	const { client, calls } = makeClient();
	const chat = new Chat({
		client,
		raw: { chatMid: "c1", chatName: "g" } as never,
	});
	assert.deepEqual(await chat.getInviteUrl(), "https://line.me/R/ti/g/abc123");
	assert.deepEqual(calls[0], {
		method: "reissueChatTicket",
		arg: { request: { reqSeq: 7, groupMid: "c1" } },
	});
});

test("Chat.joinByTicket parses URL, finds and accepts", async () => {
	const { client, calls } = makeClient();
	const chat = await Chat.joinByTicket(client, "https://line.me/R/ti/g/xyz789?from=share");
	assert.deepEqual(chat.mid, "c1");
	assert.deepEqual(
		calls.map((c) => c.method),
		["findChatByTicket", "acceptChatInvitationByTicket"],
	);
	assert.deepEqual(calls[1].arg, {
		request: { reqSeq: 7, chatMid: "c1", ticketId: "xyz789" },
	});
	assert.deepEqual(Chat.parseInviteTicket("plain-ticket"), "plain-ticket");
});

test("Chat member/invitee mids and cancelInvite", async () => {
	const { client, calls } = makeClient();
	const chat = new Chat({
		client,
		raw: {
			chatMid: "c1",
			chatName: "g",
			extra: {
				groupExtra: {
					memberMids: { u1: 1, u2: 2 },
					inviteeMids: { u3: 3 },
				},
			},
		} as never,
	});
	assert.deepEqual(chat.memberMids.sort(), ["u1", "u2"]);
	assert.deepEqual(chat.inviteeMids, ["u3"]);
	await chat.cancelInvite(["u3"]);
	assert.deepEqual(calls[0].arg, {
		request: { reqSeq: 7, chatMid: "c1", targetUserMids: ["u3"] },
	});
});

test("classifyTalkEvent maps fine-grained events", () => {
	const op = (type: string) => ({ type }) as never;
	assert.deepEqual(classifyTalkEvent(op("NOTIFIED_DESTROY_MESSAGE")), "message:delete");
	assert.deepEqual(classifyTalkEvent(op("NOTIFIED_SEND_REACTION")), "message:reaction");
	assert.deepEqual(classifyTalkEvent(op("NOTIFIED_READ_MESSAGE")), "message:read");
	assert.deepEqual(classifyTalkEvent(op("NOTIFIED_INVITE_INTO_CHAT")), "chat:invite");
	assert.deepEqual(classifyTalkEvent(op("NOTIFIED_JOIN_CHAT")), "chat:member-join");
	assert.deepEqual(classifyTalkEvent(op("NOTIFIED_DELETE_OTHER_FROM_CHAT")), "chat:member-leave");
	assert.deepEqual(classifyTalkEvent(op("NOTIFIED_UPDATE_CHAT")), "chat:update");
	assert.deepEqual(classifyTalkEvent(op("RECEIVE_MESSAGE")), undefined);
});
