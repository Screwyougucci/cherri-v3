import { afterAll, beforeAll, expect, test } from "bun:test";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { mkdtemp, mkdir, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { and, eq } from "drizzle-orm";
import Fastify from "fastify";
import { AccessToken } from "livekit-server-sdk";
import { db } from "../data/db";
import { channelViewRoles, channels, roles, userRoles, users } from "../data/schema";
import { createAccessToken } from "../lib/auth";
import { fruitPath } from "../lib/fruitFiles";
import { voiceRoutes } from "./voice";

const KEY = "view-role-regression-test";
const SECRET = "view-role-regression-secret-that-is-long-enough";
const savedKey = process.env.LIVEKIT_API_KEY;
const savedSecret = process.env.LIVEKIT_API_SECRET;
const app = Fastify();
const userId = `view-role-test-${randomBytes(6).toString("hex")}`;
const room = `view-role-test-${randomBytes(6).toString("hex")}`;
const roleName = `view-role-test-${randomBytes(6).toString("hex")}`;
let roleId = 0;

const nowSec = () => Math.floor(Date.now() / 1000);

async function signedJoinWebhook(metadata: string) {
  const body = JSON.stringify({
    event: "participant_joined",
    room: { name: `v3-channel-${room}` },
    participant: { identity: userId, metadata },
  });
  const token = new AccessToken(KEY, SECRET);
  token.sha256 = createHash("sha256").update(body).digest("base64");
  return app.inject({
    method: "POST",
    url: "/api/voice/webhook",
    headers: {
      "content-type": "application/webhook+json",
      authorization: await token.toJwt(),
    },
    payload: body,
  });
}

beforeAll(async () => {
  process.env.LIVEKIT_API_KEY = KEY;
  process.env.LIVEKIT_API_SECRET = SECRET;
  await app.register(voiceRoutes);
  await app.ready();

  const now = new Date().toISOString();
  await db.insert(users).values({
    id: userId,
    username: `vrt_${randomBytes(6).toString("hex")}`,
    passwordHash: "unused",
    display: "View Role Regression",
    pfp: "",
    badges: "[]",
    createdAt: now,
    updatedAt: now,
  });
  [{ id: roleId }] = await db
    .insert(roles)
    .values({ name: roleName, permissions: 0, createdAt: now })
    .returning({ id: roles.id });
  await db.insert(userRoles).values({ userId, roleId });
  await db.insert(channels).values({
    name: room,
    kind: "voice",
    locked: false,
    trustedOnly: false,
    createdBy: userId,
    createdAt: now,
  });
  await db.insert(channelViewRoles).values({ channelName: room, roleId });
});

afterAll(async () => {
  await db.delete(channelViewRoles).where(eq(channelViewRoles.channelName, room));
  await db.delete(channels).where(eq(channels.name, room));
  if (roleId) {
    await db.delete(userRoles).where(eq(userRoles.roleId, roleId));
    await db.delete(roles).where(eq(roles.id, roleId));
  }
  await db.delete(users).where(eq(users.id, userId));
  await app.close();
  if (savedKey === undefined) delete process.env.LIVEKIT_API_KEY;
  else process.env.LIVEKIT_API_KEY = savedKey;
  if (savedSecret === undefined) delete process.env.LIVEKIT_API_SECRET;
  else process.env.LIVEKIT_API_SECRET = savedSecret;
});

test("a member with the configured view role can obtain a voice token", async () => {
  const allowed = await app.inject({
    method: "POST",
    url: "/api/voice/token",
    headers: { authorization: `Bearer ${createAccessToken(userId, "view-role-user")}` },
    payload: { room },
  });
  expect(allowed.statusCode).toBe(200);
});

test("a previously issued LiveKit token is rejected after its channel view role is revoked", async () => {
  // A real token is issued while the account still holds the channel role.
  const issued = await app.inject({
    method: "POST",
    url: "/api/voice/token",
    headers: { authorization: `Bearer ${createAccessToken(userId, "view-role-user")}` },
    payload: { room },
  });
  expect(issued.statusCode).toBe(200);
  const issuedToken = (issued.json() as { token: string }).token;
  const claims = JSON.parse(Buffer.from(issuedToken.split(".")[1], "base64url").toString("utf8"));
  expect(typeof claims.metadata).toBe("string");

  // Simulate the channel manager removing the role after the token was issued.
  await db.delete(userRoles).where(and(eq(userRoles.userId, userId), eq(userRoles.roleId, roleId)));

  const fresh = await app.inject({
    method: "POST",
    url: "/api/voice/token",
    headers: { authorization: `Bearer ${createAccessToken(userId, "view-role-user")}` },
    payload: { room },
  });
  expect(fresh.statusCode).toBe(403);

  // LiveKit still has the earlier signed token, and reports its join to this webhook.
  const webhook = await signedJoinWebhook(claims.metadata);
  expect(webhook.statusCode).toBe(200);
  expect((webhook.json() as { removed: boolean }).removed).toBe(true);
});

test("game HTML is isolated from the app origin before it is framed", () => {
  const launcher = readFileSync(new URL("../../src/pages/Launcher.tsx", import.meta.url), "utf8");
  const start = launcher.indexOf("<iframe");
  const end = launcher.indexOf(">", start);
  expect(start).toBeGreaterThanOrEqual(0);
  const iframeTag = launcher.slice(start, end + 1);
  expect(iframeTag).toMatch(/\bsandbox\s*=/);
  expect(iframeTag).not.toMatch(/allow-same-origin/);
});

test("same-origin game HTML must carry a restrictive CSP sandbox", () => {
  const route = readFileSync(new URL("./fruit.ts", import.meta.url), "utf8");
  expect(route).toMatch(/Content-Security-Policy/i);
  expect(route).toMatch(/sandbox/i);
  expect(route).not.toMatch(/allow-same-origin/i);
});

test("the app bearer token is stored in script-readable localStorage", () => {
  const session = readFileSync(new URL("../../src/lib/session.ts", import.meta.url), "utf8");
  expect(session).toMatch(/localStorage\\.getItem\\(TOKEN_KEY\\)/);
  expect(session).toMatch(/session_token/);
});

test("the game library rejects symlinks that resolve outside its root", async () => {
  const tmp = await mkdtemp(join(tmpdir(), "cherri-fruit-symlink-"));
  const root = join(tmp, "games");
  const outside = join(tmp, "outside-secret.txt");
  await mkdir(root);
  await writeFile(outside, "synthetic test data only");
  await symlink(outside, join(root, "linked-file.txt"));
  try {
    expect(fruitPath(root, "linked-file.txt")).toBeNull();
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test("LiveKit signing credentials must not be committed in the repository config", () => {
  const config = readFileSync(new URL("../../livekit/livekit.yaml", import.meta.url), "utf8");
  const hasInlineSecret = config.split("\n").some((line) =>
    /^\s*[A-Za-z0-9_-]{8,}:\s*[A-Za-z0-9+/=]{24,}\s*$/.test(line),
  );
  expect(hasInlineSecret).toBe(false);
});
