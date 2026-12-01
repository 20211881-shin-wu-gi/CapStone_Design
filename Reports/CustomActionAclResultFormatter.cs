using System;
using System.Text;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// GUI와 보고서에서 공통으로 사용하는 통합 ACL 결과 포맷터
public static class CustomActionAclResultFormatter
{
    public static string Format(
        CustomActionAclAnalysisResult? result)
    {
        var output = new StringBuilder();

        output.AppendLine(
            "========== DETAILED ACL ANALYSIS ==========");

        if (result == null)
        {
            output.AppendLine("Analysis Status: NOT ANALYZED");
            output.AppendLine("Reason: 통합 ACL 분석 결과가 없습니다.");

            return output.ToString();
        }

        output.AppendLine($"Analysis Status: {result.Status}");

        // 민감한 참조가 포함된 경우 상세 정보 출력 제한
        if (result.ContainsSensitiveReference ||
            result.Status ==
                CustomActionAclAnalysisStatus.SensitiveRestricted ||
            result.Targets.Exists(target =>
                target.Status ==
                    CustomActionAclInspectionStatus.SensitiveRestricted ||
                target.Candidate?.Status ==
                    CustomActionAclTargetStatus.SensitiveRestricted))
        {
            output.AppendLine("Sensitive Reference: REDACTED");
            output.AppendLine("Detailed Output: RESTRICTED");
            output.AppendLine(
                "Reason: 민감한 참조 보호를 위해 상세 출력을 제한합니다.");

            return output.ToString();
        }

        output.AppendLine($"Action: {Safe(result.ActionName)}");
        output.AppendLine($"Original Type: {result.OriginalType}");
        output.AppendLine($"Base Type: {result.BaseType}");
        output.AppendLine($"Reason: {Safe(result.Reason)}");

        output.AppendLine(
            $"Execution Action: {result.IsExecutionAction}");

        output.AppendLine(
            $"Elevated Candidate: {result.IsElevatedCandidate}");

        output.AppendLine(
            $"Target Selection Performed: {result.TargetSelectionPerformed}");

        AppendSummary(output, result);

        // 개별 대상의 상세 분석 결과 출력
        for (int i = 0; i < result.Targets.Count; i++)
        {
            AppendTarget(output, result.Targets[i], i + 1);
        }

        output.AppendLine();
        output.AppendLine("[VERIFICATION BOUNDARY]");

        output.AppendLine(
            $"Runtime Verification Required: {result.RuntimeVerificationRequired}");

        output.AppendLine(
            $"Runtime Path Verified: {result.RuntimePathVerified}");

        output.AppendLine(
            $"Runtime Execution Verified: {result.RuntimeExecutionVerified}");

        output.AppendLine(
            $"Effective Access Fully Verified: {result.EffectiveAccessFullyVerified}");

        output.AppendLine(
            $"Unauthorized Privilege Escalation Verified: " +
            result.UnauthorizedPrivilegeEscalationVerified);

        output.AppendLine(
            $"Modification Reported: {result.ModificationReported}");

        output.AppendLine(
            $"Risk Verdict Change Reported: {result.RiskVerdictChangeReported}");

        output.AppendLine(
            $"Additional Review Required: {result.AdditionalReviewRequired}");

        AppendMessages(output, "LIMITATIONS", result.Limitations);
        AppendMessages(output, "ERRORS", result.Errors);

        output.AppendLine();
        output.AppendLine(
            "정적 ACL 허용 지표는 실제 사용자 쓰기 권한의 확정을 의미하지 않습니다.");

        output.AppendLine(
            "현재 파일 시스템 검사 결과는 MSI 실행 당시의 경로 및 권한을 증명하지 않습니다.");

        output.AppendLine(
            "실제 파일 열기 검사는 개별 권한 비트 전체를 검증하지 않습니다.");

        return output.ToString();
    }

    // 전체 분석 대상 및 비교 결과 집계
    private static void AppendSummary(
        StringBuilder output,
        CustomActionAclAnalysisResult result)
    {
        output.AppendLine();
        output.AppendLine("[ACL ANALYSIS SUMMARY]");

        output.AppendLine($"Total Targets: {result.TotalTargetCount}");
        output.AppendLine($"Eligible Targets: {result.EligibleTargetCount}");
        output.AppendLine($"Completed Targets: {result.CompletedTargetCount}");
        output.AppendLine($"Partial Targets: {result.PartialTargetCount}");
        output.AppendLine($"Not Analyzed Targets: {result.NotAnalyzedTargetCount}");
        output.AppendLine($"Runtime Required Targets: {result.RuntimeRequiredTargetCount}");
        output.AppendLine($"Not Found Targets: {result.NotFoundTargetCount}");
        output.AppendLine($"Access Restricted Targets: {result.AccessRestrictedTargetCount}");
        output.AppendLine($"Unsupported Targets: {result.UnsupportedTargetCount}");
        output.AppendLine($"Invalid Targets: {result.InvalidTargetCount}");
        output.AppendLine($"Failed Targets: {result.FailedTargetCount}");

        output.AppendLine(
            $"Static ACL Analysis Performed Targets: {result.StaticAnalyzedTargetCount}");

        output.AppendLine(
            $"Effective Access Analysis Performed Targets: " +
            result.EffectiveAccessAnalyzedTargetCount);

        output.AppendLine($"Compared Targets: {result.ComparedTargetCount}");
        output.AppendLine($"Review Required Targets: {result.ReviewRequiredTargetCount}");

        output.AppendLine();
        output.AppendLine("[ACCESS COMPARISON SUMMARY]");

        output.AppendLine(
            $"Total Comparison Entries: {result.TotalComparisonEntryCount}");

        output.AppendLine(
            $"Runtime Verified Permissions: {result.RuntimeVerifiedPermissionCount}");

        output.AppendLine(
            $"Runtime Not Tested Permissions: {result.RuntimeNotTestedPermissionCount}");

        output.AppendLine(
            $"Allow Consistent Permissions: {result.AllowConsistentPermissionCount}");

        output.AppendLine(
            $"Deny Consistent Candidates: {result.DenyConsistentCandidatePermissionCount}");

        output.AppendLine(
            $"Permission Differences: {result.DifferencePermissionCount}");

        output.AppendLine(
            $"Permission Conflicts: {result.ConflictPermissionCount}");
    }

    // 개별 ACL 분석 대상 출력
    private static void AppendTarget(
        StringBuilder output,
        CustomActionAclTargetResult target,
        int index)
    {
        output.AppendLine();
        output.AppendLine($"---------- ACL TARGET {index} ----------");

        output.AppendLine($"Inspection Status: {target.Status}");
        output.AppendLine($"Reason: {Safe(target.Reason)}");

        var candidate = target.Candidate;

        if (candidate != null)
        {
            output.AppendLine($"Target Role: {candidate.Role}");
            output.AppendLine($"Candidate Status: {candidate.Status}");
            output.AppendLine($"Candidate Path: {Safe(candidate.Path)}");
            output.AppendLine($"Candidate Reason: {Safe(candidate.Reason)}");

            output.AppendLine(
                $"Expected Object Kind: " +
                (candidate.ExpectedObjectKind?.ToString() ?? "UNKNOWN"));
        }
        else
        {
            output.AppendLine("Candidate: NOT AVAILABLE");
        }

        output.AppendLine(
            $"Inspected Path: {Safe(target.InspectedPath)}");

        output.AppendLine(
            $"Actual Object Kind: " +
            (target.ActualObjectKind?.ToString() ?? "UNKNOWN"));

        output.AppendLine($"Path Validated: {target.PathValidated}");
        output.AppendLine($"Object Existence Verified: {target.ObjectExistenceVerified}");
        output.AppendLine($"Object Kind Verified: {target.ObjectKindVerified}");
        output.AppendLine($"Object Identity Verified: {target.ObjectIdentityVerified}");

        AppendPermission(output, target.PermissionResult);
        AppendPath(output, target.PathResult);
        AppendModification(output, target.ModificationResult);
        AppendPrincipal(output, target.PrincipalResult);
        AppendConflict(output, target.ConflictResult);
        AppendEffectiveAccess(output, target.EffectiveAccessResult);
        AppendComparison(output, target.ComparisonResult);

        output.AppendLine();
        output.AppendLine("[TARGET VERIFICATION BOUNDARY]");

        output.AppendLine($"Runtime Path Verified: {target.RuntimePathVerified}");
        output.AppendLine($"Runtime Execution Verified: {target.RuntimeExecutionVerified}");
        output.AppendLine($"Effective Access Fully Verified: {target.EffectiveAccessFullyVerified}");
        output.AppendLine($"Modification Reported: {target.ModificationReported}");
        output.AppendLine($"Additional Review Required: {target.AdditionalReviewRequired}");

        AppendMessages(output, "TARGET LIMITATIONS", target.Limitations);
        AppendMessages(output, "TARGET ERRORS", target.Errors);
    }

    // 파일 및 디렉터리의 정적 ACL 권한 출력
    private static void AppendPermission(
        StringBuilder output,
        AclPermissionResult? result)
    {
        output.AppendLine();
        output.AppendLine("[STATIC ACL PERMISSIONS]");

        if (result == null)
        {
            output.AppendLine("Status: NOT ANALYZED");
            return;
        }

        output.AppendLine($"Status: {result.Status}");
        output.AppendLine($"Reason: {Safe(result.Reason)}");
        output.AppendLine($"Owner SID: {Safe(result.OwnerSid)}");
        output.AppendLine($"Inheritance Protected: {result.IsAccessRuleProtected}");
        output.AppendLine($"Canonical ACL: {result.IsAccessRuleCanonical}");
        output.AppendLine($"Null DACL: {result.IsNullDacl}");
        output.AppendLine($"Empty DACL: {result.IsEmptyDacl}");
        output.AppendLine($"Unsupported ACE: {result.HasUnsupportedAce}");

        foreach (var permission in result.Permissions)
        {
            output.AppendLine(
                $"  {permission.Permission}: {permission.Status}" +
                $" | Allow Rules: {permission.AllowRules.Count}" +
                $" | Deny Rules: {permission.DenyRules.Count}");
        }

        output.AppendLine();
        output.AppendLine("[ACL RULES]");

        foreach (var rule in result.Rules)
        {
            output.AppendLine(
                $"  SID={Safe(rule.Sid)}" +
                $" | Type={rule.AccessType}" +
                $" | Rights={rule.MappedRights}" +
                $" | Mask=0x{rule.MappedMask:X8}" +
                $" | Inherited={rule.IsInherited}" +
                $" | Inheritance={rule.InheritanceFlags}" +
                $" | Propagation={rule.PropagationFlags}" +
                $" | Applicable={rule.AppliesToCurrentObject}" +
                $" | Broad Group={rule.IsBroadUserGroup}");
        }

        AppendMessages(output, "STATIC ACL LIMITATIONS", result.Limitations);
    }

    // 상위 디렉터리와 상속 분석 결과 출력
    private static void AppendPath(
        StringBuilder output,
        AclPathResult? result)
    {
        output.AppendLine();
        output.AppendLine("[ANCESTOR AND INHERITANCE ANALYSIS]");

        if (result == null)
        {
            output.AppendLine("Status: NOT ANALYZED");
            return;
        }

        output.AppendLine($"Status: {result.Status}");
        output.AppendLine($"Reason: {Safe(result.Reason)}");
        output.AppendLine($"Root Reached: {result.RootReached}");
        output.AppendLine($"Completed Directories: {result.CompletedDirectoryCount}");
        output.AppendLine($"Incomplete Directories: {result.IncompleteDirectoryCount}");
        output.AppendLine($"Inheritance Source Verified: {result.InheritanceSourceVerified}");

        foreach (var directory in result.Directories)
        {
            output.AppendLine();
            output.AppendLine(
                $"  Directory: {Safe(directory.DirectoryPath)}");

            output.AppendLine(
                $"  Depth: {directory.Depth}" +
                $" | Direct Parent: {directory.IsDirectParent}" +
                $" | Root: {directory.IsRoot}");

            output.AppendLine(
                $"  Inheritance Information Available: " +
                directory.InheritanceInformationAvailable);

            output.AppendLine(
                $"  Inheritance Protected: {directory.IsInheritanceProtected}");

            output.AppendLine(
                $"  Explicit Rules: {directory.ExplicitRuleCount}" +
                $" | Inherited Rules: {directory.InheritedRuleCount}" +
                $" | Inherit Only Rules: {directory.InheritOnlyRuleCount}");

            output.AppendLine(
                $"  Object Inherit Rules: {directory.ObjectInheritRuleCount}" +
                $" | Container Inherit Rules: {directory.ContainerInheritRuleCount}" +
                $" | No Propagate Rules: {directory.NoPropagateInheritRuleCount}");

            if (directory.PermissionResult != null)
            {
                output.AppendLine(
                    $"  ACL Status: {directory.PermissionResult.Status}");

                foreach (var permission in
                    directory.PermissionResult.Permissions)
                {
                    output.AppendLine(
                        $"    {permission.Permission}: {permission.Status}");
                }
            }
        }
    }

    // 삭제 및 교체 가능성과 관련된 정적 권한 근거 출력
    private static void AppendModification(
        StringBuilder output,
        AclModificationResult? result)
    {
        output.AppendLine();
        output.AppendLine("[MODIFICATION PERMISSION INDICATORS]");

        if (result == null)
        {
            output.AppendLine("Status: NOT ANALYZED");
            return;
        }

        output.AppendLine($"Status: {result.Status}");
        output.AppendLine($"Reason: {Safe(result.Reason)}");

        foreach (var evidence in result.FileEvidence)
        {
            output.AppendLine(
                $"  File | {evidence.Permission}: {evidence.Status}");
        }

        foreach (var evidence in result.ParentEvidence)
        {
            output.AppendLine(
                $"  Parent | {evidence.Permission}: {evidence.Status}");
        }

        output.AppendLine($"Deletion Verified: {result.DeletionVerified}");
        output.AppendLine($"Replacement Verified: {result.ReplacementVerified}");
        output.AppendLine($"File Content Modified: {result.FileContentModified}");

        AppendMessages(output, "MODIFICATION LIMITATIONS", result.Limitations);
    }

    // 사용자 및 SID 분류 상태 출력
    private static void AppendPrincipal(
        StringBuilder output,
        AclPrincipalResult? result)
    {
        output.AppendLine();
        output.AppendLine("[ACL PRINCIPAL ANALYSIS]");

        output.AppendLine(
            $"Status: {result?.Status.ToString() ?? "NOT ANALYZED"}");
    }

    // Allow 및 Deny 충돌 분석 결과 출력
    private static void AppendConflict(
        StringBuilder output,
        AclConflictResult? result)
    {
        output.AppendLine();
        output.AppendLine("[ACL CONFLICT ANALYSIS]");

        if (result == null)
        {
            output.AppendLine("Status: NOT ANALYZED");
            return;
        }

        output.AppendLine($"Status: {result.Status}");
        output.AppendLine($"Same SID Conflicts: {result.SameSidConflictCount}");
        output.AppendLine($"Different SID Conflicts: {result.DifferentSidConflictCount}");
        output.AppendLine($"Conflicting Permissions: {result.ConflictingPermissionCount}");
    }

    // 현재 사용자 토큰 및 비파괴 실제 접근 검사 결과 출력
    private static void AppendEffectiveAccess(
        StringBuilder output,
        DetailedEffectiveAccessResult? result)
    {
        output.AppendLine();
        output.AppendLine("[DETAILED EFFECTIVE ACCESS]");

        if (result == null)
        {
            output.AppendLine("Status: NOT ANALYZED");
            return;
        }

        output.AppendLine($"Status: {result.Status}");
        output.AppendLine($"Reason: {Safe(result.Reason)}");
        output.AppendLine($"Context Verified: {result.ContextVerified}");
        output.AppendLine($"Standard User Candidate: {result.StandardUserCandidate}");
        output.AppendLine($"Standard User Account Verified: {result.StandardUserAccountVerified}");

        if (result.TokenResult != null)
        {
            var token = result.TokenResult;

            output.AppendLine();
            output.AppendLine("[WINDOWS TOKEN]");

            output.AppendLine($"Status: {token.Status}");
            output.AppendLine($"Current User: {Safe(token.CurrentUser)}");
            output.AppendLine($"User SID: {Safe(token.UserSid)}");
            output.AppendLine($"Context: {token.ContextKind}");
            output.AppendLine($"Administrator: {token.IsAdministrator}");
            output.AppendLine($"SYSTEM: {token.IsSystem}");
            output.AppendLine($"Elevated: {token.IsElevated}");
            output.AppendLine($"Integrity: {token.IntegrityKind}");
            output.AppendLine($"Elevation Type: {token.ElevationKind}");
        }

        if (result.GroupResult != null)
        {
            var groups = result.GroupResult;

            output.AppendLine();
            output.AppendLine("[WINDOWS TOKEN GROUPS]");

            output.AppendLine($"Status: {groups.Status}");
            output.AppendLine($"Total Groups: {groups.TotalGroupCount}");
            output.AppendLine($"Enabled Groups: {groups.EnabledGroupCount}");
            output.AppendLine($"Deny Only Groups: {groups.DenyOnlyGroupCount}");
            output.AppendLine($"Disabled Groups: {groups.DisabledGroupCount}");
            output.AppendLine($"Restricted SIDs: {groups.RestrictedSidCount}");
            output.AppendLine($"Broad User Groups: {groups.BroadUserGroupCount}");
        }

        output.AppendLine();
        output.AppendLine("[ACTUAL ACCESS TESTS]");

        foreach (var permission in result.Permissions)
        {
            output.AppendLine(
                $"  {permission.Permission}: {permission.Status}" +
                $" | Evidence: {permission.EvidenceKind}" +
                $" | Attempted: {permission.AccessAttempted}" +
                $" | Verified: {permission.AccessVerified}");

            output.AppendLine(
                $"    Reason: {Safe(permission.Reason)}");
        }

        output.AppendLine($"Allowed: {result.AllowedCount}");
        output.AppendLine($"Denied: {result.DeniedCount}");
        output.AppendLine($"Unknown: {result.UnknownCount}");
        output.AppendLine($"Not Tested: {result.NotTestedCount}");
        output.AppendLine($"Verified: {result.VerifiedCount}");

        AppendMessages(output, "EFFECTIVE ACCESS LIMITATIONS", result.Limitations);
        AppendMessages(output, "EFFECTIVE ACCESS ERRORS", result.Errors);
    }

    // 정적 ACL과 실제 접근 결과의 비교 근거 출력
    private static void AppendComparison(
        StringBuilder output,
        AclAccessComparisonResult? result)
    {
        output.AppendLine();
        output.AppendLine("[STATIC AND EFFECTIVE ACCESS COMPARISON]");

        if (result == null)
        {
            output.AppendLine("Status: NOT ANALYZED");
            return;
        }

        output.AppendLine($"Status: {result.Status}");
        output.AppendLine($"Reason: {Safe(result.Reason)}");
        output.AppendLine($"Target Path Matched: {result.TargetPathMatched}");
        output.AppendLine($"Object Kind Matched: {result.ObjectKindMatched}");

        foreach (var entry in result.Entries)
        {
            output.AppendLine(
                $"  {entry.Permission}" +
                $" | Static: {entry.StaticStatus}" +
                $" | Runtime: {entry.RuntimeStatus}" +
                $" | Relationship: {entry.Relationship}");

            output.AppendLine(
                $"    Verified: {entry.RuntimeAccessVerified}" +
                $" | Review Required: {entry.AdditionalReviewRequired}");

            output.AppendLine(
                $"    Reason: {Safe(entry.Reason)}");
        }

        output.AppendLine($"Review Required Entries: {result.ReviewRequiredCount}");

        AppendMessages(output, "COMPARISON LIMITATIONS", result.Limitations);
        AppendMessages(output, "COMPARISON ERRORS", result.Errors);
    }

    // 제한 사항 및 오류 목록 공통 출력
    private static void AppendMessages(
        StringBuilder output,
        string title,
        IEnumerable<string> messages)
    {
        bool hasMessages = false;

        foreach (string message in messages)
        {
            if (string.IsNullOrWhiteSpace(message))
                continue;

            if (!hasMessages)
            {
                output.AppendLine();
                output.AppendLine($"[{title}]");

                hasMessages = true;
            }

            output.AppendLine($"- {Safe(message)}");
        }
    }

    // 제어 문자를 제거하여 출력 구조가 깨지는 것을 방지
    private static string Safe(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return "N/A";

        var output = new StringBuilder(value.Length);

        foreach (char character in value)
        {
            if (char.IsControl(character))
            {
                output.Append($"\\u{(int)character:X4}");
            }
            else
            {
                output.Append(character);
            }
        }

        return output.ToString();
    }
}
