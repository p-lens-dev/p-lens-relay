import { isPushRequest, pushesOf, respondToPush, type PushEnvironment, type Pushes } from "@p-lens-relay/push"
import { frontOf, settingsErrorText, settingsOf, type Environment } from "@p-lens-relay/relay"

export { Bucket } from "./bucket"

type Bindings = Environment & PushEnvironment & { readonly BUCKETS: DurableObjectNamespace }

const held: { pushes: Pushes | undefined } = { pushes: undefined }

/** The relay on Cloudflare: its pushes answered by the Worker itself, and each socket handed to the Durable Object its host and label name, so that a host's can be moved on its own. */
export default {
  async fetch(request: Request, env: Bindings): Promise<Response> {
    if (isPushRequest(request)) {
      held.pushes ??= pushesOf(env)
      return respondToPush(held.pushes, request, Date.now(), (url, init) => fetch(url, init))
    }
    const settings = settingsOf(env)
    if (!settings.ok) return new Response(settingsErrorText(settings.error), { status: 500 })
    const front = frontOf(request, settings.value)
    if (front.type === "answer") return front.response
    return env.BUCKETS.get(env.BUCKETS.idFromName(`${front.host}/${front.label}`)).fetch(request)
  },
} satisfies ExportedHandler<Bindings>
