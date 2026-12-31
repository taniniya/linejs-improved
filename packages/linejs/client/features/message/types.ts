import type { MIDType } from "@evex-dev/linejs-types";

export type MentionTarget =
	| {
			all: true;
	  }
	| {
			all: false;
			mid: string;
	  };
export type DecorationsData = {
	text: string;
	emoji?: {
		productId: string;
		sticonId: string;
		version?: number;
		resourceType?: string;
		url?: string;
	};
	mention?:
		| {
				mid: string;
				all?: undefined;
		  }
		| {
				mid?: undefined;
				all: boolean;
		  };
};
export interface Mid {
	id: string;
	type: MIDType;
}

/**
 * A mention to embed in an outgoing text message. `label` is the text
 * shown after `@`; when omitted, `@All` is used for an all-mention and
 * `@unknown` for a user mention (pass the display name as `label` for a
 * readable message).
 */
export type MentionInput =
	| { all: true; label?: string }
	| { all?: false; mid: string; label?: string };
