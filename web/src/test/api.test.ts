import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, api } from "../api";
import { stubFetch, stubFetchDown } from "./helpers";

afterEach(() => {
  vi.unstubAllGlobals();
});

/** Await a promise that must reject, returning the rejection as an
 * ApiError. (Typing the .catch() inline leaves a union with the
 * success type, which tsc rightly rejects.) */
async function captureError(p: Promise<unknown>): Promise<ApiError> {
  try {
    await p;
  } catch (e) {
    return e as ApiError;
  }
  throw new Error("expected promise to reject");
}

describe("api client error handling", () => {
  it("surfaces a 404 with the server's detail", async () => {
    stubFetch(() => ({ status: 404, body: { error: "assessment not found" } }));
    const err = await captureError(api.assessment("000000000000"));
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({
      status: 404,
      message: "assessment not found",
    } satisfies Partial<ApiError>);
  });

  it("surfaces a 409 scan conflict with the running job id in the body", async () => {
    stubFetch(() => ({
      status: 409,
      body: { error: "scan_already_running", detail: "a scan is already running (job aabbccddeeff)", job_id: "aabbccddeeff" },
    }));
    const err = await captureError(api.startScan("/tmp/proj"));
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(409);
    expect(err.data?.job_id).toBe("aabbccddeeff");
  });

  it("surfaces an unreachable backend as status 0, never a silent success", async () => {
    stubFetchDown();
    const err = await captureError(api.assessments());
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(0);
    expect(err.message).toMatch(/Could not reach the backend/);
  });

  it("returns typed data on success", async () => {
    stubFetch((url) => {
      if (url === "/api/health") return { status: 200, body: { status: "ok", version: "0.1.0", mode: "local-prototype" } };
      return { status: 404, body: { error: "not found" } };
    });
    await expect(api.health()).resolves.toEqual({ status: "ok", version: "0.1.0", mode: "local-prototype" });
  });
});
