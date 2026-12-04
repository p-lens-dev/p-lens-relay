import { newPushKeyText } from "../src/new-key"

/** Makes the relay's push key and prints it, for `wrangler secret put PUSH_PRIVATE_KEY` or the `.env`: never to be committed. */
console.log(`PUSH_PRIVATE_KEY=${await newPushKeyText()}`)
