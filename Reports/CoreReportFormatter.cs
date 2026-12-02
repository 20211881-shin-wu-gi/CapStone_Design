using System;
using System.Text;

namespace MSIRiskAnalyzer;

// 통합 위험 분석 결과를 핵심 보고서로 구성
public static class CoreReportFormatter
{
    public const string FormatterVersion = "1.0.0";

    public static string Format(
        IntegratedRiskAnalysisResult? analysis)
    {
        var output = new StringBuilder();

        output.AppendLine(
            "========== CORE SECURITY REPORT ==========");

        output.AppendLine(
            $"Formatter Version: {FormatterVersion}");

        ArgumentNullException.ThrowIfNull(analysis);

        // 기존 분석 결과를 변경하지 않고 출력
        output.AppendLine(
            $"Analysis ID: {analysis.AnalysisId}");
        output.AppendLine(
            $"Rule Set Version: {analysis.RuleSetVersion}");
        output.AppendLine(
            $"Product: {Safe(analysis.ProductName)}");
        output.AppendLine(
            $"Version: {Safe(analysis.ProductVersion)}");
        output.AppendLine(
            $"Risk: {analysis.Risk}");
        output.AppendLine(
            $"Analysis Status: {analysis.Status}");
        output.AppendLine(
            $"Evidence Level: {analysis.EvidenceLevel}");
        output.AppendLine(
            $"Applied Rule: {analysis.AppliedRuleId}");
        output.AppendLine(
            $"Reason: {Safe(analysis.Reason)}");

        output.AppendLine();
        output.AppendLine("[ANALYSIS COVERAGE]");

        output.AppendLine(
            $"Input Actions: {analysis.InputActionCount}");
        output.AppendLine(
            $"Analyzed Actions: {analysis.ActionCount}");
        output.AppendLine(
            $"Completed Actions: {analysis.CompletedActionCount}");
        output.AppendLine(
            $"Partial Actions: {analysis.PartialActionCount}");
        output.AppendLine(
            $"Inventory Complete: {analysis.ActionInventoryComplete}");
        output.AppendLine(
            $"All Actions Analyzed: {analysis.AllActionsAnalyzed}");
        output.AppendLine(
            $"Action Limit Reached: {analysis.ActionLimitReached}");
        output.AppendLine(
            $"Evidence Limit Reached: {analysis.EvidenceLimitReached}");

        output.AppendLine();
        output.AppendLine("[RISK DISTRIBUTION]");

        output.AppendLine(
            $"Supported Risk: {analysis.SupportedRiskCount}");
        output.AppendLine(
            $"Potential Risk: {analysis.PotentialRiskCount}");
        output.AppendLine(
            $"Review Required: {analysis.ReviewRequiredCount}");
        output.AppendLine(
            $"Insufficient Evidence: {analysis.InsufficientEvidenceCount}");
        output.AppendLine(
            $"No Risk Indicators: {analysis.NoRiskIndicatorsObservedCount}");
        output.AppendLine(
            $"Not Analyzed: {analysis.NotAnalyzedCount}");
        output.AppendLine(
            $"Access Restricted Actions: {analysis.AccessRestrictedActionCount}");
        output.AppendLine(
            $"Conflicting Actions: {analysis.ConflictingActionCount}");
        output.AppendLine(
            $"Total Evidence: {analysis.EvidenceCount}");

        // 개별 위험 분석 결과를 누락하지 않음
        output.AppendLine();
        output.AppendLine("[ACTION RISK INVENTORY]");

        int index = 0;

        foreach (var action in analysis.Actions)
        {
            output.AppendLine(
                $"{++index:D3} | " +
                $"{Safe(action.ActionName)} | " +
                $"Risk={action.Risk} | " +
                $"Status={action.AnalysisStatus} | " +
                $"Evidence={action.EvidenceLevel} | " +
                $"Count={action.EvidenceCount}");
        }

        output.AppendLine(
            $"Displayed Actions: {index}/{analysis.ActionCount}");

        // 실제 실행 및 권한상승 검증 여부를 별도로 표시
        output.AppendLine();
        output.AppendLine("[VERIFICATION BOUNDARIES]");

        output.AppendLine(
            $"Unauthorized Privilege Escalation Verified: " +
            $"{analysis.UnauthorizedPrivilegeEscalationVerified}");
        output.AppendLine(
            $"Execution Session Verified: " +
            $"{analysis.ExecutionSessionVerified}");
        output.AppendLine(
            $"Evidence Authenticity Verified: " +
            $"{analysis.EvidenceAuthenticityVerified}");
        output.AppendLine(
            $"Legacy Risk Verdict Changed: " +
            $"{analysis.LegacyRiskVerdictChanged}");
        output.AppendLine(
            $"Package Executed: {analysis.PackageExecuted}");
        output.AppendLine(
            $"File Content Modified: {analysis.FileContentModified}");

        output.AppendLine();
        output.AppendLine("[ANALYSIS LIMITATIONS]");

        foreach (string limitation in analysis.Limitations)
            output.AppendLine("- " + Safe(limitation));

        output.AppendLine();
        output.AppendLine("[RECOMMENDED CHECKS]");

        foreach (string check in analysis.RecommendedChecks)
            output.AppendLine("- " + Safe(check));

        output.AppendLine();
        output.AppendLine("[REPORT SCOPE]");
        output.AppendLine(
            "전체 통합 위험 분석 항목의 요약을 제공합니다.");
        output.AppendLine(
            "개별 증거 및 MSI 테이블은 상세 보고서에서 확인해야 합니다.");
        output.AppendLine(
            "위험 후보는 실제 권한상승 성공을 의미하지 않습니다.");

        return output.ToString();
    }

    // 줄바꿈과 제어문자를 이용한 보고서 구조 변형 방지
    private static string Safe(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return "";

        var output = new StringBuilder(value.Length);

        foreach (char c in value)
            output.Append(char.IsControl(c) ? ' ' : c);

        return output.ToString();
    }
}
