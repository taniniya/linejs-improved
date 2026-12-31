import type * as line from "@evex-dev/linejs-types";

/**
 * Fine-grained talk events derived from raw operations. The raw
 * operation is always also delivered through the `event` event.
 */
export type TalkEventName =
	| "message:delete"
	| "message:reaction"
	| "message:read"
	| "chat:invite"
	| "chat:member-join"
	| "chat:member-leave"
	| "chat:update";

const EVENT_MAP: Record<string, TalkEventName> = {
	DESTROY_MESSAGE: "message:delete",
	NOTIFIED_DESTROY_MESSAGE: "message:delete",
	SEND_REACTION: "message:reaction",
	NOTIFIED_SEND_REACTION: "message:reaction",
	NOTIFIED_READ_MESSAGE: "message:read",
	RECEIVE_READ_WATERMARK: "message:read",
	INVITE_INTO_CHAT: "chat:invite",
	NOTIFIED_INVITE_INTO_CHAT: "chat:invite",
	NOTIFIED_JOIN_CHAT: "chat:member-join",
	ACCEPT_CHAT_INVITATION: "chat:member-join",
	NOTIFIED_ACCEPT_CHAT_INVITATION: "chat:member-join",
	NOTIFIED_LEAVE_CHAT: "chat:member-leave",
	DELETE_SELF_FROM_CHAT: "chat:member-leave",
	NOTIFIED_DELETE_SELF_FROM_CHAT: "chat:member-leave",
	DELETE_OTHER_FROM_CHAT: "chat:member-leave",
	NOTIFIED_DELETE_OTHER_FROM_CHAT: "chat:member-leave",
	UPDATE_CHAT: "chat:update",
	NOTIFIED_UPDATE_CHAT: "chat:update",
};

/**
 * Classifies a talk operation into a fine-grained event name, or
 * `undefined` when the operation has no dedicated event (it is still
 * delivered through `event`).
 */
export function classifyTalkEvent(event: line.Operation): TalkEventName | undefined {
	return EVENT_MAP[String(event.type)];
}
