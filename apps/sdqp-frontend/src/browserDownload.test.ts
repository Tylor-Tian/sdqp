import { describe, expect, it, vi } from "vitest";
import { saveDownloadPreviewToBrowser } from "./browserDownload";

describe("browserDownload", () => {
  it("starts a browser download for an exported evidence file", () => {
    const click = vi.fn();
    const originalCreateElement = document.createElement.bind(document);
    const createObjectURL = vi.fn().mockReturnValue("blob:sdqp-download");
    const revokeObjectURL = vi.fn();
    const createElement = vi.spyOn(document, "createElement").mockImplementation((tagName) => {
      const element = originalCreateElement(tagName);
      if (tagName === "a") {
        element.click = click;
      }
      return element;
    });

    const result = saveDownloadPreviewToBrowser(
      {
        content: '{"ok":true}',
        contentType: "application/json",
        fileName: "evidence.json"
      },
      {
        documentRef: document,
        urlApi: {
          createObjectURL,
          revokeObjectURL
        }
      }
    );

    expect(result).toEqual({ fileName: "evidence.json", started: true });
    expect(createObjectURL).toHaveBeenCalledWith(expect.any(Blob));
    expect(click).toHaveBeenCalledTimes(1);
    expect(revokeObjectURL).toHaveBeenCalledWith("blob:sdqp-download");
    expect(document.querySelector('a[download="evidence.json"]')).toBeNull();

    createElement.mockRestore();
  });

  it("skips download startup when browser Blob URLs are unavailable", () => {
    const result = saveDownloadPreviewToBrowser(
      {
        content: "download preview",
        contentType: "text/plain",
        fileName: "evidence.txt"
      },
      {
        documentRef: document,
        urlApi: null
      }
    );

    expect(result).toEqual({ fileName: "evidence.txt", started: false });
  });
});
