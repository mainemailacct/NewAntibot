import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { eq } from "drizzle-orm";
import { memberships, orgInvites, users } from "../src/db/schema.js";
import { sha256Hex } from "../src/lib/crypto.js";
import { canManage } from "../src/modules/org/index.js";
import { call, cookieOf, makeEnv, register, uniq, type Session, type TestEnv } from "./helpers.js";
import { rip } from "./keys-helpers.js";
import { checkResponse } from "./openapi.js";

let t: TestEnv;
beforeAll(async () => {
  t = await makeEnv();
});
afterAll(async () => {
  await t.close();
});

type Role = "owner" | "admin" | "member" | "viewer";
const ROLES: Role[] = ["owner", "admin", "member", "viewer"];
const PW = "correct-horse-battery";

const tokenOf = (inviteUrl: string): string => new URL(inviteUrl).searchParams.get("token") ?? "";

async function invite(who: Session, role: Role, email = `${uniq("inv")}@example.com`) {
  return call(t.app, "POST", "/v1/org/members", { cookie: who.cookie, ip: rip(), body: { email, name: "Invitee", role } });
}
async function accept(token: string, name = "Joined") {
  return call(t.app, "POST", "/v1/auth/accept-invite", { ip: rip(), body: { token, password: PW, name } });
}
/** Invite + accept as `owner`, returning the new member's session. */
async function newMember(owner: Session, role: Role): Promise<Session> {
  const inv = await invite(owner, role);
  expect(inv.statusCode).toBe(201);
  const acc = await accept(tokenOf(inv.json().inviteUrl));
  expect(acc.statusCode).toBe(200);
  const me = acc.json();
  return { cookie: cookieOf(acc), userId: me.user.id, orgId: me.org.id, email: me.user.email };
}

describe("invites", () => {
  it("creates a pending member with a one-time URL; token hashed at rest; accept sets password/name and joins with the role", async () => {
    const o = await register(t.app);
    const email = `${uniq("new")}@example.com`;
    const inv = await invite(o, "member", email);
    expect(inv.statusCode).toBe(201);
    checkResponse("/org/members", "post", inv);
    const { member, inviteUrl } = inv.json();
    expect(member).toMatchObject({ email, role: "member", status: "invited" });
    expect(inviteUrl).toMatch(/\/accept-invite\?token=[A-Za-z0-9_-]{43}$/);
    const token = tokenOf(inviteUrl);
    const [row] = await t.db.select().from(orgInvites).where(eq(orgInvites.userId, member.userId));
    expect(row?.tokenHash).toBe(sha256Hex(token));
    expect(JSON.stringify(row)).not.toContain(token);
    const ttl = (row?.expiresAt.getTime() ?? 0) - Date.now();
    expect(ttl).toBeGreaterThan(71.9 * 3600_000);
    expect(ttl).toBeLessThanOrEqual(72 * 3600_000);
    // pending user cannot log in
    expect((await call(t.app, "POST", "/v1/auth/login", { ip: rip(), body: { email, password: "!" } })).statusCode).toBe(401);

    const acc = await accept(token, "Neo");
    expect(acc.statusCode).toBe(200);
    checkResponse("/auth/accept-invite", "post", acc);
    expect(acc.json()).toMatchObject({ role: "member", org: { id: o.orgId }, user: { email, name: "Neo" } });
    const me = await call(t.app, "GET", "/v1/auth/me", { cookie: cookieOf(acc) });
    expect(me.json().role).toBe("member");
    const login = await call(t.app, "POST", "/v1/auth/login", { ip: rip(), body: { email, password: PW } });
    expect(login.statusCode).toBe(200);
    const [m] = await t.db.select().from(memberships).where(eq(memberships.userId, member.userId));
    expect(m?.role).toBe("member");
  });

  it("is single use (409 on reuse), 404 for unknown tokens, 403 when expired, 400 on bad input", async () => {
    const o = await register(t.app);
    const inv = await invite(o, "viewer");
    const token = tokenOf(inv.json().inviteUrl);
    expect((await accept(token)).statusCode).toBe(200);
    const reuse = await accept(token);
    expect(reuse.statusCode).toBe(409);
    checkResponse("/auth/accept-invite", "post", reuse);
    const unknown = await accept("x".repeat(43));
    expect(unknown.statusCode).toBe(404);
    checkResponse("/auth/accept-invite", "post", unknown);

    const inv2 = await invite(o, "member");
    const tok2 = tokenOf(inv2.json().inviteUrl);
    await t.db.update(orgInvites).set({ expiresAt: new Date(Date.now() - 1000) }).where(eq(orgInvites.tokenHash, sha256Hex(tok2)));
    const expired = await accept(tok2);
    expect(expired.statusCode).toBe(403);
    expect(expired.json().error.code).toBe("invite_expired");
    checkResponse("/auth/accept-invite", "post", expired);
    // expired invite shows as still "invited"; re-inviting the same e-mail issues a fresh token and kills the old one
    const re = await invite(o, "member", inv2.json().member.email);
    expect(re.statusCode).toBe(201);
    expect((await accept(tok2)).statusCode).toBe(404);
    expect((await accept(tokenOf(re.json().inviteUrl))).statusCode).toBe(200);

    const short = await call(t.app, "POST", "/v1/auth/accept-invite", { ip: rip(), body: { token: "t".repeat(43), password: "short", name: "x" } });
    expect(short.statusCode).toBe(400);
    checkResponse("/auth/accept-invite", "post", short);
  });

  it("concurrent accepts of one token: exactly one wins", async () => {
    const o = await register(t.app);
    const token = tokenOf((await invite(o, "member")).json().inviteUrl);
    const rs = await Promise.all([accept(token), accept(token), accept(token)]);
    expect(rs.map((r) => r.statusCode).sort()).toEqual([200, 409, 409]);
  });

  it("refuses e-mails that already have an account (409) and cannot hijack it", async () => {
    const o = await register(t.app);
    const other = await register(t.app);
    const r = await invite(o, "member", other.email);
    expect(r.statusCode).toBe(409);
    checkResponse("/org/members", "post", r);
    const [u] = await t.db.select().from(users).where(eq(users.id, other.userId));
    expect(u?.passwordHash).not.toBe("!");
  });

  it("validates the body (400) and is rate limited per IP", async () => {
    const o = await register(t.app);
    for (const body of [{ email: "nope", name: "x", role: "member" }, { email: "a@b.example", name: "", role: "member" }, { email: "a@b.example", name: "x", role: "root" }]) {
      const r = await call(t.app, "POST", "/v1/org/members", { cookie: o.cookie, ip: rip(), body });
      expect(r.statusCode).toBe(400);
      checkResponse("/org/members", "post", r);
    }
    const ip = rip();
    let last = 0;
    for (let i = 0; i < 22; i++) {
      last = (await call(t.app, "POST", "/v1/org/members", { cookie: o.cookie, ip, body: { email: `${uniq("rl")}@example.com`, name: "x", role: "viewer" } })).statusCode;
    }
    expect(last).toBe(429);
  });
});

describe("members list / update / remove", () => {
  it("lists active + invited members with pagination, org-scoped", async () => {
    const o = await register(t.app);
    await newMember(o, "admin");
    await invite(o, "viewer");
    const foreign = await register(t.app);
    const res = await call(t.app, "GET", "/v1/org/members", { cookie: o.cookie });
    expect(res.statusCode).toBe(200);
    checkResponse("/org/members", "get", res);
    const items = res.json().items as { userId: string; role: Role; status: string; email: string }[];
    expect(items).toHaveLength(3);
    expect(items.map((i) => i.status).sort()).toEqual(["active", "active", "invited"]);
    expect(items.find((i) => i.userId === foreign.userId)).toBeUndefined();
    expect(items.find((i) => i.userId === o.userId)?.role).toBe("owner");
    const p1 = await call(t.app, "GET", "/v1/org/members", { cookie: o.cookie, query: { limit: 2 } });
    expect(p1.json().items).toHaveLength(2);
    expect(p1.json().nextCursor).toBeTruthy();
    const p2 = await call(t.app, "GET", "/v1/org/members", { cookie: o.cookie, query: { limit: 2, cursor: p1.json().nextCursor } });
    expect(p2.json().items).toHaveLength(1);
    expect(p2.json().nextCursor).toBeNull();
    expect((await call(t.app, "GET", "/v1/org/members", { query: { cursor: "bad" }, cookie: o.cookie })).statusCode).toBe(400);
    expect((await call(t.app, "GET", "/v1/org/members")).statusCode).toBe(401);
  });

  it("owner changes roles; the change applies immediately; invariant: at least one owner", async () => {
    const o = await register(t.app);
    const m = await newMember(o, "member");
    const up = await call(t.app, "PATCH", `/v1/org/members/${m.userId}`, { cookie: o.cookie, body: { role: "admin" } });
    expect(up.statusCode).toBe(200);
    checkResponse("/org/members/{userId}", "patch", up);
    expect(up.json()).toMatchObject({ userId: m.userId, role: "admin", status: "active" });
    expect((await call(t.app, "GET", "/v1/org/members", { cookie: m.cookie })).statusCode).toBe(200); // admin now

    // sole owner cannot demote or remove themselves
    const demote = await call(t.app, "PATCH", `/v1/org/members/${o.userId}`, { cookie: o.cookie, body: { role: "admin" } });
    expect(demote.statusCode).toBe(409);
    expect(demote.json().error.code).toBe("last_owner");
    checkResponse("/org/members/{userId}", "patch", demote);
    const rm = await call(t.app, "DELETE", `/v1/org/members/${o.userId}`, { cookie: o.cookie });
    expect(rm.statusCode).toBe(409);
    checkResponse("/org/members/{userId}", "delete", rm);
    // with a second owner the first can step down, and the last one then cannot
    const o2 = await newMember(o, "owner");
    expect((await call(t.app, "PATCH", `/v1/org/members/${o.userId}`, { cookie: o.cookie, body: { role: "member" } })).statusCode).toBe(200);
    expect((await call(t.app, "PATCH", `/v1/org/members/${o2.userId}`, { cookie: o2.cookie, body: { role: "member" } })).statusCode).toBe(409);
    expect((await call(t.app, "DELETE", `/v1/org/members/${o2.userId}`, { cookie: o2.cookie })).statusCode).toBe(409);
  });

  it("concurrent demotions of two owners never leave zero owners", async () => {
    const a = await register(t.app);
    const b = await newMember(a, "owner");
    const rs = await Promise.all([
      call(t.app, "PATCH", `/v1/org/members/${a.userId}`, { cookie: b.cookie, body: { role: "viewer" } }),
      call(t.app, "PATCH", `/v1/org/members/${b.userId}`, { cookie: a.cookie, body: { role: "viewer" } }),
    ]);
    expect(rs.map((r) => r.statusCode).sort()).toEqual([200, 409]);
    const owners = await t.db.select().from(memberships).where(eq(memberships.orgId, a.orgId));
    expect(owners.filter((m) => m.role === "owner")).toHaveLength(1);
  });

  it("removal ends access immediately (401), 404 for strangers/invalid ids, pending invites can be revoked", async () => {
    const o = await register(t.app);
    const m = await newMember(o, "member");
    const del = await call(t.app, "DELETE", `/v1/org/members/${m.userId}`, { cookie: o.cookie });
    expect(del.statusCode).toBe(204);
    expect((await call(t.app, "GET", "/v1/links", { cookie: m.cookie })).statusCode).toBe(401);
    expect((await call(t.app, "DELETE", `/v1/org/members/${m.userId}`, { cookie: o.cookie })).statusCode).toBe(404);
    const nf = await call(t.app, "PATCH", `/v1/org/members/${m.userId}`, { cookie: o.cookie, body: { role: "viewer" } });
    expect(nf.statusCode).toBe(404);
    checkResponse("/org/members/{userId}", "patch", nf);
    expect((await call(t.app, "DELETE", "/v1/org/members/xyz", { cookie: o.cookie })).statusCode).toBe(404);
    const foreign = await register(t.app);
    expect((await call(t.app, "DELETE", `/v1/org/members/${foreign.userId}`, { cookie: o.cookie })).statusCode).toBe(404);

    const inv = await invite(o, "viewer");
    const tok = tokenOf(inv.json().inviteUrl);
    const upd = await call(t.app, "PATCH", `/v1/org/members/${inv.json().member.userId}`, { cookie: o.cookie, body: { role: "member" } });
    expect(upd.json()).toMatchObject({ status: "invited", role: "member" });
    expect((await call(t.app, "DELETE", `/v1/org/members/${inv.json().member.userId}`, { cookie: o.cookie })).statusCode).toBe(204);
    expect((await accept(tok)).statusCode).toBe(404);
    const bad = await call(t.app, "PATCH", `/v1/org/members/${o.userId}`, { cookie: o.cookie, body: { role: "god" } });
    expect(bad.statusCode).toBe(400);
    checkResponse("/org/members/{userId}", "patch", bad);
  });

  it("a member may leave (self-removal); audit entries are written without secrets", async () => {
    const o = await register(t.app);
    const m = await newMember(o, "viewer");
    expect((await call(t.app, "DELETE", `/v1/org/members/${m.userId}`, { cookie: m.cookie })).statusCode).toBe(204);
    const audit = JSON.stringify((await call(t.app, "GET", "/v1/audit-log", { cookie: o.cookie })).json());
    for (const a of ["member.invite", "member.accept_invite", "member.remove"]) expect(audit).toContain(a);
    expect(audit).not.toMatch(/token=|inviteUrl/);
  });
});

describe("RBAC matrix (actor role x action x target role)", () => {
  it("canManage encodes owners-all / admins-member+viewer / others-none", () => {
    for (const a of ROLES) for (const tr of ROLES) {
      const expected = a === "owner" || (a === "admin" && (tr === "member" || tr === "viewer"));
      expect(canManage(a, tr), `${a}->${tr}`).toBe(expected);
    }
  });

  for (const actorRole of ROLES) {
    it(`actor=${actorRole}`, async () => {
      const owner = await register(t.app);
      const actor = actorRole === "owner" ? await newMember(owner, "owner") : await newMember(owner, actorRole);
      const canList = actorRole === "owner" || actorRole === "admin";
      expect((await call(t.app, "GET", "/v1/org/members", { cookie: actor.cookie })).statusCode).toBe(canList ? 200 : 403);

      for (const target of ROLES) {
        const allowed = canManage(actorRole, target);
        // invite
        const i = await invite(actor, target);
        expect(i.statusCode, `invite ${target}`).toBe(allowed ? 201 : 403);
        checkResponse("/org/members", "post", i);
        // remove
        const victim = await newMember(owner, target);
        const d = await call(t.app, "DELETE", `/v1/org/members/${victim.userId}`, { cookie: actor.cookie });
        expect(d.statusCode, `delete ${target}`).toBe(allowed ? 204 : 403);
        // patch target -> every new role
        for (const next of ROLES) {
          const v = await newMember(owner, target);
          const p = await call(t.app, "PATCH", `/v1/org/members/${v.userId}`, { cookie: actor.cookie, body: { role: next } });
          const ok = canManage(actorRole, target) && canManage(actorRole, next);
          expect(p.statusCode, `patch ${target}->${next}`).toBe(ok ? 200 : 403);
          checkResponse("/org/members/{userId}", "patch", p);
        }
      }
    });
  }
});
