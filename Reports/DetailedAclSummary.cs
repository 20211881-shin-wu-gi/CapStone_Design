using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace MSIRiskAnalyzer;

// 기존 위험 판정과 독립적인 세부 ACL 분석 통계
public static class DetailedAclSummary
{
    // 민감한 참조가 포함된 분석 결과 확인
    private static bool IsRestricted(
        CustomActionAclAnalysisResult result)
    {
        return result.ContainsSensitiveReference ||
            result.Status ==
                CustomActionAclAnalysisStatus.SensitiveRestricted ||
            result.Targets.Any(target =>
                target.Status ==
                    CustomActionAclInspectionStatus.SensitiveRestricted ||
                target.Candidate?.Status ==
                    CustomActionAclTargetStatus.SensitiveRestricted);
    }

    // 분석 결과 전체를 집계하되 위험 판정은 변경하지 않음
    public static string Format(
        IEnumerable<CustomActionAclAnalysisResult> results,
        int totalActions)
    {
        ArgumentNullException.ThrowIfNull(results);

        if (totalActions < 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(totalActions));
        }

        var actions = results.Distinct().ToList();

        var visible = actions
            .Where(result => !IsRestricted(result))
            .ToList();

        var targets = visible
            .SelectMany(result => result.Targets)
            .ToList();

        int restrictedCount = actions.Count - visible.Count;

        var output = new StringBuilder();

        output.AppendLine(
            "========== DETAILED ACL ANALYSIS SUMMARY ==========");

        output.AppendLine(
            $"Total CustomActions: {totalActions}");

        output.AppendLine(
            $"Detailed ACL Results: {actions.Count}");

        output.AppendLine(
            $"Actions Without Detailed Result: " +
            $"{Math.Max(0, totalActions - actions.Count)}");

        output.AppendLine(
            $"Sensitive Restricted Results: {restrictedCount}");

        output.AppendLine(
            $"Additional Review Required Results: " +
            $"{actions.Count(result => result.AdditionalReviewRequired)}");

        output.AppendLine();
        output.AppendLine("[ACL ANALYSIS STATUS]");

        foreach (var status in
            Enum.GetValues<CustomActionAclAnalysisStatus>())
        {
            output.AppendLine(
                $"{status}: " +
                $"{visible.Count(result => result.Status == status)}");
        }

        output.AppendLine();
        output.AppendLine("[ACL TARGET STATISTICS]");

        output.AppendLine(
            $"Total Target Entries: {targets.Count}");

        output.AppendLine(
            $"Eligible Target Entries: " +
            $"{visible.Sum(result => result.EligibleTargetCount)}");

        foreach (var status in
            Enum.GetValues<CustomActionAclInspectionStatus>())
        {
            output.AppendLine(
                $"{status}: " +
                $"{targets.Count(target => target.Status == status)}");
        }

        output.AppendLine(
            $"Static ACL Analyzed Targets: " +
            $"{visible.Sum(result => result.StaticAnalyzedTargetCount)}");

        output.AppendLine(
            $"Additional Review Required Targets: " +
            $"{visible.Sum(result => result.ReviewRequiredTargetCount)}");

        output.AppendLine();
        output.AppendLine("[EFFECTIVE ACCESS STATISTICS]");

        var accessResults = targets
            .Where(target => target.EffectiveAccessResult != null)
            .Select(target => target.EffectiveAccessResult!)
            .ToList();

        output.AppendLine(
            $"Effective Access Analyzed Targets: " +
            $"{visible.Sum(result => result.EffectiveAccessAnalyzedTargetCount)}");

        output.AppendLine(
            $"Effective Access Results: {accessResults.Count}");

        foreach (var status in
            Enum.GetValues<DetailedEffectiveAccessStatus>())
        {
            output.AppendLine(
                $"{status}: " +
                $"{accessResults.Count(result => result.Status == status)}");
        }

        output.AppendLine(
            $"Total Permission Entries: " +
            $"{accessResults.Sum(result => result.TotalPermissionCount)}");

        output.AppendLine(
            $"Allowed Permission Entries: " +
            $"{accessResults.Sum(result => result.AllowedCount)}");

        output.AppendLine(
            $"Denied Permission Entries: " +
            $"{accessResults.Sum(result => result.DeniedCount)}");

        output.AppendLine(
            $"Unknown Permission Entries: " +
            $"{accessResults.Sum(result => result.UnknownCount)}");

        output.AppendLine(
            $"Not Tested Permission Entries: " +
            $"{accessResults.Sum(result => result.NotTestedCount)}");

        output.AppendLine(
            $"Verified Permission Entries: " +
            $"{accessResults.Sum(result => result.VerifiedCount)}");

        output.AppendLine();
        output.AppendLine("[ACCESS COMPARISON STATISTICS]");

        output.AppendLine(
            $"Compared Targets: " +
            $"{visible.Sum(result => result.ComparedTargetCount)}");

        output.AppendLine(
            $"Total Comparison Entries: " +
            $"{visible.Sum(result => result.TotalComparisonEntryCount)}");

        output.AppendLine(
            $"Runtime Verified Entries: " +
            $"{visible.Sum(result => result.RuntimeVerifiedPermissionCount)}");

        output.AppendLine(
            $"Runtime Not Tested Entries: " +
            $"{visible.Sum(result => result.RuntimeNotTestedPermissionCount)}");

        output.AppendLine(
            $"Allow Consistent Entries: " +
            $"{visible.Sum(result => result.AllowConsistentPermissionCount)}");

        output.AppendLine(
            $"Deny Consistent Candidate Entries: " +
            $"{visible.Sum(result => result.DenyConsistentCandidatePermissionCount)}");

        output.AppendLine(
            $"Difference Entries: " +
            $"{visible.Sum(result => result.DifferencePermissionCount)}");

        output.AppendLine(
            $"Conflict Entries: " +
            $"{visible.Sum(result => result.ConflictPermissionCount)}");

        output.AppendLine();
        output.AppendLine("[VERIFICATION BOUNDARIES]");

        output.AppendLine(
            $"Runtime Path Verified Results: " +
            $"{visible.Count(result => result.RuntimePathVerified)}");

        output.AppendLine(
            $"Runtime Execution Verified Results: " +
            $"{visible.Count(result => result.RuntimeExecutionVerified)}");

        output.AppendLine(
            $"Effective Access Fully Verified Results: " +
            $"{visible.Count(result => result.EffectiveAccessFullyVerified)}");

        output.AppendLine(
            $"Unauthorized Privilege Escalation Verified Results: " +
            $"{visible.Count(result => result.UnauthorizedPrivilegeEscalationVerified)}");

        output.AppendLine(
            $"Modification Reported: " +
            $"{actions.Any(result => result.ModificationReported)}");

        output.AppendLine(
            $"Risk Verdict Change Reported: " +
            $"{actions.Any(result => result.RiskVerdictChangeReported)}");

        output.AppendLine();
        output.AppendLine("[DETAILED ACL LIMITATIONS]");
        output.AppendLine(GetLimitations());

        return output.ToString();
    }

    // 화면과 보고서에서 공통으로 사용하는 분석 제한 사항
    public static string GetLimitations()
    {
        return string.Join(
            Environment.NewLine,
            new[]
            {
                "세부 ACL 통계는 기존 위험 판정과 독립적입니다.",
                "분석 대상 수는 고유 파일 수가 아닌 분석 결과 항목 수입니다.",
                "민감 정보가 포함된 결과는 세부 통계에서 제외됩니다.",
                "결과가 없거나 검증 항목이 0개인 경우 안전성을 의미하지 않습니다.",
                "정적 ACL 허용 및 거부 지표는 실제 접근 권한 확정 결과가 아닙니다.",
                "복합 접근 요청의 거부는 개별 권한 비트의 거부를 확정하지 않습니다.",
                "실제 접근 검사는 현재 실행 사용자 컨텍스트에 한정됩니다.",
                "일반 사용자 후보는 계정 유형의 완전한 검증을 의미하지 않습니다.",
                "예상 경로 및 보조 참조 후보는 실제 실행 경로를 확정하지 않습니다.",
                "파일 삭제 및 교체 가능성은 실제 변경 작업으로 검증하지 않습니다.",
                "세부 ACL 분석만으로 비인가 권한상승을 확정하지 않습니다.",
                "Canary 및 Sysmon 실행 증거는 별도의 검증 결과로 관리됩니다."
            });
    }
}
