import { sha256 } from "@noble/hashes/sha2.js"
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js"

/**
 * The line a postbox is at, worked out from its key's pubkey alone
 * (PROTOCOL.md §4.1): so a relay sees whose a postbox is from the event
 * itself, with nothing kept of who opened it first.
 */
export const postboxLine = (pubkey: string): string => bytesToHex(sha256(utf8ToBytes(`p-lens/pln-1:postbox:${pubkey}`))).slice(0, 32)
