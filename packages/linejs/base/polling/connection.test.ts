import { assert, test } from "vite-plus/test";
import { Polling } from "./mod.ts";

test("Polling reports connection state transitions", async () => {
	const states: string[] = [];
	let reads = 0;
	const client = {
		authToken: "t",
		log() {},
		push: {
			initializeConn: () => Promise.resolve({}),
			InitAndRead: () => {
				reads++;
				if (reads === 1) return Promise.reject(new Error("dropped"));
				return new Promise(() => {});
			},
			closeAll() {},
		},
	} as never;
	const polling = new Polling(client);
	const off = polling.onConnectionState((event) => {
		states.push(`${event.state}:${event.attempt}`);
		if (event.state === "disconnected") polling.stopLegyPusher();
	});
	await polling.initLegyPusher();
	assert.deepEqual(states, ["connecting:0", "connected:0", "disconnected:1", "stopped:1"]);
	assert.deepEqual(polling.connectionState, "stopped");
	off();
});
