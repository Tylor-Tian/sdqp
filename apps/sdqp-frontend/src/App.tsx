import "./App.css";
import { useState } from "react";
import { createBrowserClient, type FrontendClient } from "./api";
import { ConsoleContentComposition } from "./components/ConsoleContentComposition";
import { WorkspaceRootShell } from "./components/WorkspaceRootShell";
import { useConsoleAppModel } from "./useConsoleAppModel";

export { buildFieldCatalog, buildPersonaCatalog } from "./useConsoleAppModel";

export function App({
  client,
  pollIntervalMs = 450
}: {
  client?: FrontendClient;
  pollIntervalMs?: number;
}) {
  // Create the browser client exactly once and keep it stable across renders.
  // Using a default parameter (`client = createBrowserClient()`) would build a
  // brand new client on every render, discarding the session attached via
  // setSession() — which made post-login requests like analysis templates fire
  // without the bearer token and fail with 401. Tests can still inject a client.
  const [fallbackClient] = useState(() => createBrowserClient());
  const appModel = useConsoleAppModel({
    client: client ?? fallbackClient,
    pollIntervalMs
  });

  return (
    <WorkspaceRootShell>
      <ConsoleContentComposition
        heroPanelProps={appModel.heroPanelProps}
        securityNoticeBannerProps={appModel.securityNoticeBannerProps}
        mfaChallengePanelProps={appModel.mfaChallengePanelProps}
        showWorkspace={appModel.showWorkspace}
        workspaceVisibility={appModel.workspaceVisibility}
        projectControlPanelProps={appModel.projectControlPanelProps}
        permissionsPanelProps={appModel.permissionsPanelProps}
        securityPanelProps={appModel.securityPanelProps}
        approvalQueuePanelProps={appModel.approvalQueuePanelProps}
        queryWorkbenchPanelProps={appModel.queryWorkbenchPanelProps}
        uebaAuditPanelProps={appModel.uebaAuditPanelProps}
        detailPagePanelProps={appModel.detailPagePanelProps}
        analysisTemplatesPanelProps={appModel.analysisTemplatesPanelProps}
        evidenceExportPanelProps={appModel.evidenceExportPanelProps}
      />
    </WorkspaceRootShell>
  );
}
