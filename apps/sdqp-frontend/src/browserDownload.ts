import type { DownloadPreview } from "./api";

type BrowserDownloadRuntime = {
  documentRef?: Document;
  urlApi?: Pick<typeof URL, "createObjectURL" | "revokeObjectURL"> | null;
};

export type BrowserDownloadResult = {
  fileName: string;
  started: boolean;
};

export function saveDownloadPreviewToBrowser(
  preview: DownloadPreview,
  runtime: BrowserDownloadRuntime = {}
): BrowserDownloadResult {
  const documentRef = runtime.documentRef ?? globalThis.document;
  const urlApi = runtime.urlApi ?? globalThis.URL;
  const fileName = preview.fileName.trim() || "download.txt";

  if (!documentRef || !urlApi?.createObjectURL || !urlApi.revokeObjectURL) {
    return { fileName, started: false };
  }

  const blob = new Blob([preview.content], { type: preview.contentType });
  const objectUrl = urlApi.createObjectURL(blob);
  const link = documentRef.createElement("a");
  link.href = objectUrl;
  link.download = fileName;
  link.style.display = "none";

  documentRef.body.appendChild(link);
  link.click();
  link.remove();
  urlApi.revokeObjectURL(objectUrl);

  return { fileName, started: true };
}
