/** A new key's JWK text, for `PUSH_PRIVATE_KEY`: made on the operator's machine, never by the relay. */
export const newPushKeyText = async (): Promise<string> => {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])
  const { kty, crv, x, y, d } = await crypto.subtle.exportKey("jwk", pair.privateKey)
  return JSON.stringify({ kty, crv, x, y, d })
}
