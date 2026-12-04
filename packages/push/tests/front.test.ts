import { describe, expect, test } from "bun:test"
import { isPushRequest, pushesOf, respondToPush, type Send } from "../src/front"
import { newPushKeyText } from "../src/new-key"
import { fromBase64Url } from "../src/vapid"

const NOW = Date.UTC(2026, 11, 4)
const ENDPOINT = "https://fcm.googleapis.com/fcm/send/abc"

const asked = (path: string, init: RequestInit = {}): Request => new Request(`https://relay.example.com${path}`, init)

const sending = (body: unknown): Request => asked("/push/send", { method: "POST", body: JSON.stringify(body) })

const pushes = async () => pushesOf({ PUSH_PRIVATE_KEY: await newPushKeyText(), PUSH_CONTACT: "mailto:relay@example.com" })

type Sent = { url: string; init: RequestInit }

const recording = (status: number): { readonly sent: Sent[]; readonly send: Send } => {
  const sent: Sent[] = []
  return { sent, send: async (url, init) => (sent.push({ url, init }), new Response(null, { status })) }
}

const verified = async (authorization: string, publicKey: string): Promise<Readonly<Record<string, unknown>>> => {
  const [, token, key] = /^vapid t=(\S+), k=(\S+)$/.exec(authorization) ?? []
  expect(key).toBe(publicKey)
  const [header, claims, signature] = (token ?? "").split(".")
  const verifying = await crypto.subtle.importKey("raw", fromBase64Url(publicKey) ?? new Uint8Array(), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"])
  const holds = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, verifying, fromBase64Url(signature ?? "") ?? new Uint8Array(), new TextEncoder().encode(`${header}.${claims}`))
  expect(holds).toBe(true)
  return JSON.parse(new TextDecoder().decode(fromBase64Url(claims ?? "")))
}

describe("a relay's pushes", () => {
  test("are asked for under /push/ alone, which no line's label is", () => {
    expect(isPushRequest(asked("/push/send"))).toBe(true)
    expect(isPushRequest(asked("/3f"))).toBe(false)
    expect(isPushRequest(asked("/"))).toBe(false)
  })

  test("say the key a device subscribes with", async () => {
    const answer = await respondToPush(await pushes(), asked("/push/key"), NOW, recording(201).send)
    expect(answer.headers.get("access-control-allow-origin")).toBe("*")
    expect(fromBase64Url(((await answer.json()) as { key: string }).key)?.length).toBe(65)
  })

  test("send a sealed push on to its push service, signed for its origin", async () => {
    const running = await pushes()
    const { key } = (await (await respondToPush(running, asked("/push/key"), NOW, recording(201).send)).json()) as { key: string }
    const service = recording(201)
    const answer = await respondToPush(running, sending({ endpoint: ENDPOINT, push: "AAEC" }), NOW, service.send)
    expect(answer.status).toBe(204)
    expect(service.sent.map(({ url }) => url)).toEqual([ENDPOINT])
    const headers = new Headers(service.sent[0]?.init.headers)
    expect(headers.get("content-encoding")).toBe("aes128gcm")
    expect(headers.get("ttl")).toBe("300")
    expect(service.sent[0]?.init.body).toEqual(Uint8Array.of(0, 1, 2))
    const claims = await verified(headers.get("authorization") ?? "", key)
    expect(claims).toEqual({ aud: "https://fcm.googleapis.com", exp: NOW / 1000 + 12 * 60 * 60, sub: "mailto:relay@example.com" })
  })

  test("say a subscription is gone where the push service does", async () => {
    expect((await respondToPush(await pushes(), sending({ endpoint: ENDPOINT, push: "AAEC" }), NOW, recording(410).send)).status).toBe(410)
    expect((await respondToPush(await pushes(), sending({ endpoint: ENDPOINT, push: "AAEC" }), NOW, recording(500).send)).status).toBe(502)
  })

  test("post nowhere but a push service, and nothing but a push", async () => {
    const service = recording(201)
    expect((await respondToPush(await pushes(), sending({ endpoint: "https://example.com/hook", push: "AAEC" }), NOW, service.send)).status).toBe(403)
    expect((await respondToPush(await pushes(), sending({ endpoint: "http://fcm.googleapis.com/x", push: "AAEC" }), NOW, service.send)).status).toBe(400)
    expect((await respondToPush(await pushes(), sending({ endpoint: ENDPOINT, push: "A".repeat(5600) }), NOW, service.send)).status).toBe(400)
    expect((await respondToPush(await pushes(), sending({ endpoint: ENDPOINT }), NOW, service.send)).status).toBe(400)
    expect((await respondToPush(await pushes(), asked("/push/other"), NOW, service.send)).status).toBe(404)
    expect(service.sent).toEqual([])
  })

  test("send nothing without the relay's push key", async () => {
    expect((await respondToPush(pushesOf({}), sending({ endpoint: ENDPOINT, push: "AAEC" }), NOW, recording(201).send)).status).toBe(503)
  })
})
