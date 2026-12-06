import assert from "node:assert/strict";
import test from "node:test";
import { TOPIC_IDS } from "../../assets/wyt-support-content.mjs";
import worker from "./index.mjs";

const endpoint = "https://work.example/v1/chat";
const origin = "https://wanyutong.tw";
const incomingIp = "203.0.113.7";
const baseline = { locale: "zh-Hant", question: "那剩幾則在哪裡看？", previousTopic: 4 };

function request(value = baseline, { headers = {}, url = endpoint, method = "POST", raw } = {}) {
  const requestHeaders = new Headers({
    Origin: origin,
    "Content-Type": "application/json",
    "CF-Connecting-IP": incomingIp,
    ...headers,
  });
  return new Request(url, {
    method,
    headers: requestHeaders,
    body: method === "POST" ? (raw ?? JSON.stringify(value)) : undefined,
  });
}

function mockEnv(init = {}) {
  const calls = { visitor: [], service: [], inference: [] };
  return {
    calls,
    env: {
      WYT_AI_FREE_VERIFIED: init.free ?? "true",
      VISITOR_LIMIT: {
        async limit(arg) {
          calls.visitor.push(arg);
          return { success: init.allowVisitor ?? true };
        },
      },
      SERVICE_LIMIT: {
        async limit(arg) {
          calls.service.push(arg);
          return { success: init.allowService ?? true };
        },
      },
      AI: {
        async run(...args) {
          calls.inference.push(args);
          if (init.infer) return init.infer(...args);
          return { response: { topic: 4, focus: "usage_status", opener: 0 } };
        },
      },
    },
  };
}

test("readiness checks require Free verification and the required bindings, with no inference", async () => {
  for (const free of ["true", "false", "TRUE", "1", true]) {
    const { calls, env } = mockEnv({ free });
    const wanted = free === "true";
    const result = await worker.fetch(new Request("https://work.example/ready"), env);
    assert.equal(result.status, wanted ? 200 : 503);
    assert.deepEqual(await result.json(), { enabled: wanted });
    assert.deepEqual(calls, { visitor: [], service: [], inference: [] });
    if (!wanted) assert.equal((await worker.fetch(request(), env)).status, 503);
    assert.equal(calls.inference.length, 0);
  }
  const { env } = mockEnv();
  delete env.SERVICE_LIMIT;
  assert.equal((await worker.fetch(request(), env)).status, 503);
});

test("CORS validates canonical origins and path/method are strict", async () => {
  const { env, calls } = mockEnv();
  const forbidden = await worker.fetch(request(baseline, { headers: { Origin: "https://evil.example" } }), env);
  assert.equal(forbidden.status, 403);
  assert.equal(forbidden.headers.get("Access-Control-Allow-Origin"), null);
  const preflight = await worker.fetch(request(baseline, { method: "OPTIONS", headers: {
    "Access-Control-Request-Method": "POST",
    "Access-Control-Request-Headers": "Content-Type",
  } }), env);
  assert.equal(preflight.status, 204);
  assert.equal(preflight.headers.get("Access-Control-Allow-Origin"), origin);
  assert.equal(preflight.headers.get("Access-Control-Allow-Methods"), "POST, OPTIONS");
  assert.equal(preflight.headers.get("Access-Control-Allow-Credentials"), null);
  assert.equal((await worker.fetch(request(baseline, { method: "GET" }), env)).status, 405);
  assert.equal((await worker.fetch(request(baseline, { url: "https://work.example/other" }), env)).status, 404);
  assert.deepEqual(calls, { visitor: [], service: [], inference: [] });
});

test("rejects malformed, oversized, and unsupported input before model or rate allocation", async () => {
  const { env, calls } = mockEnv();
  for (const value of [
    [],
    null,
    { ...baseline, locale: "vi" },
    { ...baseline, locale: ["en"] },
    { ...baseline, question: "？" },
    { ...baseline, question: "12345" },
    { ...baseline, question: "用\u202e量" },
    { ...baseline, question: "用量".repeat(121) },
    { ...baseline, previousTopic: 12 },
    { ...baseline, previousTopic: "4" },
    { ...baseline, userId: "synthetic-extra-field" },
  ]) assert.equal((await worker.fetch(request(value), env)).status, 400);
  assert.equal((await worker.fetch(request(baseline, { raw: "{" }), env)).status, 400);
  assert.equal((await worker.fetch(request(baseline, { raw: " ".repeat(2_049) }), env)).status, 400);
  assert.equal((await worker.fetch(request(baseline, { headers: { "Content-Type": "text/plain" } }), env)).status, 400);
  assert.deepEqual(calls, { visitor: [], service: [], inference: [] });
});

test("detected contact identifiers and individual transactions never reach the model", async () => {
  const { env, calls } = mockEnv();
  for (const question of [
    "請寄到 test@example.invalid 告訴我怎麼開始",
    "聯絡電話 0912-345-678，可以查我的問題嗎？",
    "訂單編號 ECPAY-48217 帳務有問題",
    "看看這個群組 Uaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "可以讀 https://example.invalid/foo 嗎",
    "付款成功了但還沒開通",
    "My invoice for my payment is missing",
    "pembayaran gagal",
    "支払いのにまだ反映されない",
    "결제했는데 아직 안 돼요",
  ]) assert.equal((await worker.fetch(request({ ...baseline, question }), env)).status, 400, question);
  assert.deepEqual(calls, { visitor: [], service: [], inference: [] });
});

test("routes contextual follow-up without moving raw platform identifiers or allowing tools", async () => {
  const { env, calls } = mockEnv();
  const response = await worker.fetch(request(), env);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { topic: 4, focus: "usage_status", lead: "" });
  const [model, payload, options] = calls.inference[0];
  assert.equal(model, "@cf/google/gemma-4-26b-a4b-it");
  assert.equal(options.rejectIfBusy, true);
  assert.equal(Object.hasOwn(payload, "tools"), false);
  assert.equal(Object.hasOwn(payload, "user"), false);
  assert.equal(JSON.stringify(payload).includes(incomingIp), false);
  assert.deepEqual(JSON.parse(payload.messages[1].content), {
    question: baseline.question.normalize("NFKC"), previousTopic: baseline.previousTopic,
  });
  assert.match(calls.visitor[0].key, /^[0-9a-f]{32}$/u);
});

test("validates all web FAQ IDs and discards arbitrary generated language or actions", async () => {
  for (const topic of TOPIC_IDS) {
    const { env } = mockEnv({
      infer: async () => ({ choices: [{ message: {
        content: JSON.stringify({ topic, focus: "usage_status", opener: 2, output: "未核准的退款資訊" }),
      } }] }),
    });
    const response = await worker.fetch(request(), env);
    assert.deepEqual(await response.json(), {
      topic, focus: topic === 4 ? "usage_status" : null, lead: "這裡幫你整理重點。",
    });
  }
  for (const responseText of [
    { topic: 12, opener: 1 },
    { topic: "4", opener: 1 },
    { topic: null, opener: 2 },
    "{broken",
    "I transferred your money",
  ]) {
    const { env } = mockEnv({ infer: async () => ({ response: responseText }) });
    assert.deepEqual(await (await worker.fetch(request(), env)).json(), { topic: null, focus: null, lead: "" });
  }
  const { env } = mockEnv({
    infer: async () => ({ response: { topic: 4, focus: "approve_payment", opener: "@信用卡退款" } }),
  });
  assert.deepEqual(await (await worker.fetch(request(), env)).json(), { topic: 4, focus: null, lead: "" });
});

test("six locales return locale-dependent approved copy only", async () => {
  const expected = {
    "zh-Hant": "這裡幫你整理重點。", "zh-Hans": "这里帮你整理重点。",
    en: "Here's the part that applies.", ja: "関係する点を整理しますね。",
    ko: "관련 내용을 정리해 드릴게요.", id: "Ini bagian yang sesuai.",
  };
  for (const [locale, lead] of Object.entries(expected)) {
    const { env } = mockEnv({ infer: async () => ({ response: { topic: 4, focus: null, opener: 2 } }) });
    const response = await worker.fetch(request({ ...baseline, locale }), env);
    assert.deepEqual(await response.json(), { topic: 4, focus: null, lead });
  }
});

test("limits and provider quota fail closed with no paid fallback", async () => {
  for (const flags of [{ allowVisitor: false }, { allowService: false }]) {
    const { env, calls } = mockEnv(flags);
    assert.equal((await worker.fetch(request(), env)).status, 429);
    assert.equal(calls.inference.length, 0);
  }
  const { env, calls } = mockEnv({ infer: async () => { throw { code: 3036 }; } });
  const denied = await worker.fetch(request(), env);
  assert.equal(denied.status, 429);
  assert.deepEqual(await denied.json(), { error: "faq_fallback" });
  assert.equal(calls.inference.length, 1);
  const outage = mockEnv({ infer: async () => { throw new Error("upstream unavailable"); } });
  assert.equal((await worker.fetch(request(), outage.env)).status, 503);
  assert.equal(outage.calls.inference.length, 1);
});

test("bounds concurrent inferences in a Worker isolate", async () => {
  const { promise, resolve } = Promise.withResolvers();
  const { env, calls } = mockEnv({ infer: () => promise });
  const tasks = Array.from({ length: 5 }, () => worker.fetch(request(), env));
  try {
    const limited = await Promise.race(tasks);
    assert.equal(limited.status, 429);
    assert.equal(calls.inference.length, 4);
  } finally {
    resolve({ response: { topic: 4, opener: 0 } });
  }
  assert.deepEqual((await Promise.all(tasks)).map(result => result.status).sort(), [200, 200, 200, 200, 429]);
});

test("slow model falls back without submitting a second inference", async () => {
  const { promise, resolve } = Promise.withResolvers();
  const { env, calls } = mockEnv({ infer: () => promise });
  try {
    const response = await worker.fetch(request(), env);
    assert.equal(response.status, 503);
    assert.equal(calls.inference.length, 1);
  } finally {
    resolve({ response: { topic: 4, opener: 0 } });
  }
});
