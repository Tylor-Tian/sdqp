import type { ComponentProps } from "react";
import { ApprovalQueuePanel } from "./ApprovalQueuePanel";
import { AnalysisWorkspaceShell, type AnalysisWorkspaceShellProps } from "./AnalysisWorkspaceShell";
import { AuthenticatedWorkspaceShell } from "./AuthenticatedWorkspaceShell";
import { DetailPagePanel } from "./DetailPagePanel";
import { PermissionsPanel } from "./PermissionsPanel";
import { ProjectControlPanel } from "./ProjectControlPanel";
import { QueryWorkbenchPanel } from "./QueryWorkbenchPanel";
import { SecurityPanel } from "./SecurityPanel";
import { UebaAuditPanel } from "./UebaAuditPanel";
import type { WorkspaceVisibility } from "../useConsoleAppModel";

export type AuthenticatedWorkspaceCompositionProps = {
  showWorkspace: boolean;
  workspaceVisibility: WorkspaceVisibility;
  projectControlPanelProps: ComponentProps<typeof ProjectControlPanel>;
  permissionsPanelProps: ComponentProps<typeof PermissionsPanel>;
  securityPanelProps: ComponentProps<typeof SecurityPanel>;
  approvalQueuePanelProps: ComponentProps<typeof ApprovalQueuePanel>;
  queryWorkbenchPanelProps: ComponentProps<typeof QueryWorkbenchPanel>;
  uebaAuditPanelProps: ComponentProps<typeof UebaAuditPanel>;
  detailPagePanelProps: ComponentProps<typeof DetailPagePanel>;
} & Pick<AnalysisWorkspaceShellProps, "analysisTemplatesPanelProps" | "evidenceExportPanelProps">;

export function AuthenticatedWorkspaceComposition({
  showWorkspace,
  workspaceVisibility,
  projectControlPanelProps,
  permissionsPanelProps,
  securityPanelProps,
  approvalQueuePanelProps,
  queryWorkbenchPanelProps,
  uebaAuditPanelProps,
  detailPagePanelProps,
  analysisTemplatesPanelProps,
  evidenceExportPanelProps
}: AuthenticatedWorkspaceCompositionProps) {
  if (!showWorkspace) {
    return null;
  }

  return (
    <AuthenticatedWorkspaceShell
      projectControlPanel={<ProjectControlPanel {...projectControlPanelProps} />}
      permissionsPanel={
        workspaceVisibility.showPermissionsPanel ? (
          <PermissionsPanel {...permissionsPanelProps} />
        ) : null
      }
      securityPanel={
        workspaceVisibility.showSecurityPanel ? <SecurityPanel {...securityPanelProps} /> : null
      }
      approvalQueuePanel={
        workspaceVisibility.showApprovalQueuePanel ? (
          <ApprovalQueuePanel {...approvalQueuePanelProps} />
        ) : null
      }
      queryWorkbenchPanel={
        workspaceVisibility.showQueryWorkbenchPanel ? (
          <QueryWorkbenchPanel {...queryWorkbenchPanelProps} />
        ) : null
      }
      uebaAuditPanel={
        workspaceVisibility.showUebaAuditPanel ? <UebaAuditPanel {...uebaAuditPanelProps} /> : null
      }
      detailPagePanel={
        workspaceVisibility.showAnalysisWorkspace ? <DetailPagePanel {...detailPagePanelProps} /> : null
      }
      analysisWorkspaceShell={
        workspaceVisibility.showAnalysisWorkspace ? (
          <AnalysisWorkspaceShell
            analysisTemplatesPanelProps={analysisTemplatesPanelProps}
            evidenceExportPanelProps={evidenceExportPanelProps}
          />
        ) : null
      }
    />
  );
}
