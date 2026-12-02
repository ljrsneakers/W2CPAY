// SHA-256 helpers backed by Web Crypto (SubtleCrypto). Available only in a
// secure context — https:// in production and http://localhost during dev — so
// the whole Admin app must be served from one of those.

/** Lowercase 64-char hex SHA-256 of a UTF-8 string. */
export async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input)
  const digest = await crypto.subtle.digest('SHA-256', bytes)
  return bytesToHex(new Uint8Array(digest))
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = ''
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, '0')
  }
  return hex
}
