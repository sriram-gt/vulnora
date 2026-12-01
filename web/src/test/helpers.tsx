import { vi } from "vitest";

/** Minimal fake Response: enough of the Fetch API for api.ts
 * (ok / status / statusText / json). */
export function fakeResponse(status: number, body: unknown): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: status === 200 ? "OK" : `Error ${status}`,
    json: async () => body,
    text: async () => (typeof body === "string" ? body : JSON.stringify(body)),
  } as Response;
}

export type FetchHandler = (url: string, init?: RequestInit) => { status: number; body: unknown } | Promise<{ status: number; body: unknown }>;

/** Stub global fetch with a URL-keyed handler. The handler returns
 * {status, body} per request; unmatched URLs are a 404 so a test
 * never silently passes on an unmocked call. Returns the mock so
 * tests can assert on call counts. */
export function stubFetch(handler: FetchHandler) {
  const mock = vi.fn(async (url: string, init?: RequestInit) => {
    const r = await handler(url, init);
    return fakeResponse(r.status, r.body);
  });
  vi.stubGlobal("fetch", mock);
  return mock;
}

/** A fetch stub that rejects every request (backend unreachable). */
export function stubFetchDown() {
  const mock = vi.fn(async () => {
    throw new TypeError("Failed to fetch");
  });
  vi.stubGlobal("fetch", mock);
  return mock;
}
