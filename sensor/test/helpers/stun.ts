import { createSocket, type Socket } from "node:dgram";
import { networkInterfaces } from "node:os";

/** First non-internal IPv4 address of this machine (null when none). */
export function lanAddress(): string | null {
  for (const list of Object.values(networkInterfaces())) {
    for (const i of list ?? []) if (i.family === "IPv4" && !i.internal) return i.address;
  }
  return null;
}

/** Minimal RFC 5389 Binding responder with XOR-MAPPED-ADDRESS, bound to 0.0.0.0 on an ephemeral port. */
export async function startStun(): Promise<{ port: number; requests: number; close(): void }> {
  const sock: Socket = createSocket("udp4");
  const st = { port: 0, requests: 0, close: () => sock.close() };
  sock.on("message", (msg, rinfo) => {
    if (msg.length < 20 || msg.readUInt16BE(0) !== 0x0001) return;
    st.requests++;
    const cookie = msg.subarray(4, 8);
    const addr = rinfo.address.split(".").map(Number);
    const val = Buffer.alloc(8);
    val.writeUInt8(0, 0);
    val.writeUInt8(1, 1);
    val.writeUInt16BE(rinfo.port ^ 0x2112, 2);
    for (let i = 0; i < 4; i++) val[4 + i] = (addr[i] as number) ^ (cookie[i] as number);
    const attr = Buffer.alloc(4 + 8);
    attr.writeUInt16BE(0x0020, 0);
    attr.writeUInt16BE(8, 2);
    val.copy(attr, 4);
    const head = Buffer.alloc(20);
    head.writeUInt16BE(0x0101, 0);
    head.writeUInt16BE(attr.length, 2);
    msg.copy(head, 4, 4, 20);
    sock.send(Buffer.concat([head, attr]), rinfo.port, rinfo.address);
  });
  await new Promise<void>((r) => sock.bind(0, "0.0.0.0", r));
  st.port = sock.address().port;
  return st;
}
