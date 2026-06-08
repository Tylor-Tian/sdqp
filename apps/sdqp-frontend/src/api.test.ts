import { describe, expect, it } from "vitest";
import { resolveApiBaseUrl, resolveDownloadFileName } from "./api";

describe("frontend api configuration", () => {
  it("uses same-origin requests when no api base url is configured", () => {
    expect(resolveApiBaseUrl({})).toBe("");
  });

  it("normalizes an explicitly configured api base url", () => {
    expect(resolveApiBaseUrl({ VITE_SDQP_API_BASE_URL: "http://localhost:8080/" })).toBe(
      "http://localhost:8080"
    );
  });

  it("extracts filenames from download content-disposition headers", () => {
    expect(resolveDownloadFileName('attachment; filename="evidence.json"')).toBe("evidence.json");
    expect(resolveDownloadFileName("attachment; filename*=UTF-8''evidence-%E4%B8%AD%E5%9B%BD.json")).toBe(
      "evidence-\u4e2d\u56fd.json"
    );
    expect(resolveDownloadFileName(null)).toBe("download.txt");
  });
});
