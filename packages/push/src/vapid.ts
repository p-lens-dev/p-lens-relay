/** A relay's push key (RFC 8292): the P-256 pair it signs every push with, and its public half as a subscription names it. */
export type PushKey = { readonly privateKey: CryptoKey; readonly publicKey: string }

const encoder = new TextEncoder()

export const toBase64Url = (bytes: Uint8Array): string =>
  btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join("")).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "")

export const fromBase64Url = (text: string): Uint8Array<ArrayBuffer> | undefined => {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) return undefined
  const padded = text.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(text.length / 4) * 4, "=")
  return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0))
}

type PrivateJwk = { readonly kty: "EC"; readonly crv: "P-256"; readonly x: string; readonly y: string; readonly d: string }

const isPrivateJwk = (value: unknown): value is PrivateJwk => {
  if (typeof value !== "object" || value === null) return false
  const { kty, crv, x, y, d } = value as Readonly<Record<string, unknown>>
  return kty === "EC" && crv === "P-256" && typeof x === "string" && typeof y === "string" && typeof d === "string"
}

const parsed = (text: string): unknown => {
  try {
    return JSON.parse(text)
  } catch {
    return undefined
  }
}

/** The public key as a subscription is made with: the uncompressed point, 65 bytes. */
const publicKeyOf = (jwk: PrivateJwk): string | undefined => {
  const [x, y] = [fromBase64Url(jwk.x), fromBase64Url(jwk.y)]
  return x?.length === 32 && y?.length === 32 ? toBase64Url(Uint8Array.of(4, ...x, ...y)) : undefined
}

/** The relay's push key read from its JWK text (`PUSH_PRIVATE_KEY`), or none where it is no P-256 private key. */
export const importPushKey = async (text: string): Promise<PushKey | undefined> => {
  const jwk = parsed(text)
  if (!isPrivateJwk(jwk)) return undefined
  const publicKey = publicKeyOf(jwk)
  if (publicKey === undefined) return undefined
  const privateKey = await crypto.subtle.importKey("jwk", { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, d: jwk.d }, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]).catch(() => undefined)
  return privateKey === undefined ? undefined : { privateKey, publicKey }
}

/** How long a push's token holds, in seconds: under RFC 8292's day, and long past any push's journey. */
const TOKEN_SECONDS = 12 * 60 * 60

const segment = (value: unknown): string => toBase64Url(encoder.encode(JSON.stringify(value)))

/**
 * The `Authorization` a push service is sent (RFC 8292): a JWT for the
 * endpoint's origin, signed by the relay's push key, naming how to reach whoever
 * runs it, and the key it is checked by.
 */
export const vapidAuthorization = async (key: PushKey, endpoint: URL, contact: string, now: number): Promise<string> => {
  const unsigned = `${segment({ typ: "JWT", alg: "ES256" })}.${segment({ aud: endpoint.origin, exp: Math.floor(now / 1000) + TOKEN_SECONDS, sub: contact })}`
  const signature = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.privateKey, encoder.encode(unsigned)))
  return `vapid t=${unsigned}.${toBase64Url(signature)}, k=${key.publicKey}`
}
