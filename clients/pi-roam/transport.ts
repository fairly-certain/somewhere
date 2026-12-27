// pi-env's byte stream over the bridge's WebSocket. Both the server and the workers import it, so it imports types only.
import type { Transport, TransportEvents } from "@earendil-works/pi-roam/v1/worker";

/** Opens a stream to a new pi-env daemon serving `token`, at bridge address `url`. */
export function openBridge(
	url: string,
	token: string,
	events: TransportEvents,
	signal: AbortSignal,
): Promise<Transport> {
	return new Promise((resolve, reject) => {
		const socket = new WebSocket(`${url}/${token}`);
		socket.binaryType = "arraybuffer";
		const abort = () => socket.close();
		signal.addEventListener("abort", abort, { once: true });
		let opened = false;
		const gone = Promise.withResolvers<void>();
		socket.onopen = () => {
			opened = true;
			resolve({
				write: (data) => {
					if (socket.readyState === WebSocket.OPEN) socket.send(data as Uint8Array<ArrayBuffer>);
				},
				close: () => {
					socket.close();
					return gone.promise;
				},
			});
		};
		socket.onmessage = ({ data }) => events.data(new Uint8Array(data as ArrayBuffer));
		socket.onclose = () => {
			signal.removeEventListener("abort", abort);
			gone.resolve();
			// The address holds a secret: it stays out of every message.
			if (opened) events.end("the connection to the Somewhere machine closed");
			else reject(new Error("somewhere: the machine's bridge refused the connection"));
		};
	});
}
