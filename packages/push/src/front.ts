import { fromBase64Url, importPushKey, vapidAuthorization, type PushKey } from "./vapid"

/** What a relay's pushes are set by: its private key, as JWK text, and how whoever runs it is reached, a `mailto:` or an `https:` address, which push services may ask for. Without both, it sends none. */
export type PushEnvironment = { readonly PUSH_PRIVATE_KEY?: string | undefined; readonly PUSH_CONTACT?: string | undefined }

/** A push sent on: how the relay reaches a push service, so that a test can stand in for it. */
export type Send = (url: string, init: RequestInit) => Promise<Response>

/** A relay's pushes as they run: its key, read the first time it is wanted, and how whoever runs it is reached. */
export type Pushes = {
  readonly key: () => Promise<PushKey | undefined>
  readonly contact: string | undefined
}

/** The push services a relay sends to, by host: those the browsers that take Web Push subscribe at. Any other address is refused, so the relay is no way to post anywhere. */
const PUSH_SERVICES: readonly RegExp[] = [/^fcm\.googleapis\.com$/, /^updates\.push\.services\.mozilla\.com$/, /^web\.push\.apple\.com$/, /^[a-z0-9-]+\.notify\.windows\.com$/]

/** The most a push carries, sealed (RFC 8291): one record of 4096 bytes. */
const LARGEST_PUSH = 4096

/** How long a push service keeps a push for a phone it cannot reach, in seconds: a win is news for a few minutes, not after. */
const KEPT_FOR = 300

const KEY_PATH = "/push/key"

const SEND_PATH = "/push/send"

/** Pushes are asked for from the app, wherever it is served; nothing is sent with credentials. */
const CORS = { "access-control-allow-origin": "*", "access-control-allow-headers": "content-type", "access-control-allow-methods": "GET, POST" }

type Refusal = "not-found" | "not-a-push" | "not-a-push-service" | "gone" | "no-key" | "push-service-failed"

const refused = (status: number, type: Refusal): Response => Response.json({ error: { type } }, { status, headers: CORS })

/** A relay's pushes over its key's text and its contact. */
export const pushesOf = (environment: PushEnvironment): Pushes => {
  const held: { key: Promise<PushKey | undefined> | undefined } = { key: undefined }
  return {
    key: () => {
      if (held.key === undefined) held.key = environment.PUSH_PRIVATE_KEY === undefined ? Promise.resolve(undefined) : importPushKey(environment.PUSH_PRIVATE_KEY)
      return held.key
    },
    contact: environment.PUSH_CONTACT,
  }
}

/** Whether a request is for the relay's pushes rather than its lines: no line's label is `push`. */
export const isPushRequest = (request: Request): boolean => new URL(request.url).pathname.startsWith("/push/")

/** A push as it was asked for: the endpoint a subscription named, and the push, sealed for it by the app. */
type Asked = { readonly endpoint: URL; readonly push: Uint8Array<ArrayBuffer> }

const endpointOf = (text: unknown): URL | undefined => {
  if (typeof text !== "string") return undefined
  try {
    const url = new URL(text)
    return url.protocol === "https:" && url.port === "" && url.username === "" ? url : undefined
  } catch {
    return undefined
  }
}

const askedOf = (body: unknown): Asked | undefined => {
  if (typeof body !== "object" || body === null) return undefined
  const { endpoint, push } = body as Readonly<Record<string, unknown>>
  const url = endpointOf(endpoint)
  const sealed = typeof push === "string" ? fromBase64Url(push) : undefined
  return url !== undefined && sealed !== undefined && sealed.length > 0 && sealed.length <= LARGEST_PUSH ? { endpoint: url, push: sealed } : undefined
}

const isPushService = (endpoint: URL): boolean => PUSH_SERVICES.some((host) => host.test(endpoint.hostname))

const bodyOf = (request: Request): Promise<unknown> => request.json().catch(() => undefined)

const answerOf = (status: number): Response =>
  status >= 200 && status < 300 ? new Response(null, { status: 204, headers: CORS }) : status === 404 || status === 410 ? refused(410, "gone") : refused(502, "push-service-failed")

const sendOn = async (pushes: Pushes, request: Request, now: number, send: Send): Promise<Response> => {
  const asked = askedOf(await bodyOf(request))
  if (asked === undefined) return refused(400, "not-a-push")
  if (!isPushService(asked.endpoint)) return refused(403, "not-a-push-service")
  const key = await pushes.key()
  if (key === undefined || pushes.contact === undefined) return refused(503, "no-key")
  const sent = await send(asked.endpoint.href, {
    method: "POST",
    headers: { authorization: await vapidAuthorization(key, asked.endpoint, pushes.contact, now), "content-encoding": "aes128gcm", "content-type": "application/octet-stream", ttl: String(KEPT_FOR), urgency: "high" },
    body: asked.push,
  }).catch(() => undefined)
  return sent === undefined ? refused(502, "push-service-failed") : answerOf(sent.status)
}

const keyAnswer = async (pushes: Pushes): Promise<Response> => {
  const key = await pushes.key()
  return key === undefined ? refused(503, "no-key") : Response.json({ key: key.publicKey }, { headers: CORS })
}

/**
 * A relay's pushes (PROTOCOL.md §8.1), wherever it runs: `GET /push/key`
 * says the public key a device subscribes with; `POST /push/send` sends a
 * push the app sealed for one subscription on to its push service, signed
 * by the key, reading nothing of it and keeping nothing of it.
 */
export const respondToPush = async (pushes: Pushes, request: Request, now: number, send: Send): Promise<Response> => {
  const path = new URL(request.url).pathname
  if ((path === KEY_PATH || path === SEND_PATH) && request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS })
  if (path === KEY_PATH && request.method === "GET") return keyAnswer(pushes)
  if (path === SEND_PATH && request.method === "POST") return sendOn(pushes, request, now, send)
  return refused(404, "not-found")
}
