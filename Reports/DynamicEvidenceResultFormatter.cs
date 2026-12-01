using System.Text;

namespace MSIRiskAnalyzer;

// 통합 증거 분석 결과를 읽기 전용 문자열로 변환
public static class DynamicEvidenceResultFormatter
{
    public static string FormatSummary(
        DynamicEvidenceAnalysisResult result)
    {
        var sb = new StringBuilder();

        sb.AppendLine($"Status: {result.Status}");
        sb.AppendLine($"Reason: {Safe(result.Reason)}");
        sb.AppendLine($"Input Count: {result.InputCount}");
        sb.AppendLine($"Evidence Count: {result.EvidenceCount}");
        sb.AppendLine($"Available Evidence: {result.AvailableEvidenceCount}");
        sb.AppendLine($"Partial Evidence: {result.PartialEvidenceCount}");
        sb.AppendLine($"Access Restricted: {result.AccessRestrictedCount}");
        sb.AppendLine($"Failed Evidence: {result.FailedEvidenceCount}");
        sb.AppendLine($"Invalid Input: {result.InvalidInputCount}");
        sb.AppendLine($"Duplicate Input: {result.DuplicateInputCount}");

        sb.AppendLine($"Runtime Observations: {result.RuntimeObservationCount}");
        sb.AppendLine($"SYSTEM Execution Observations: {result.SystemExecutionObservationCount}");
        sb.AppendLine($"User Write Observations: {result.UserWriteObservationCount}");

        sb.AppendLine($"Comparisons: {result.Comparisons.Count}");
        sb.AppendLine($"Consistent Comparisons: {result.ConsistentComparisonCount}");
        sb.AppendLine($"Conflicting Comparisons: {result.ConflictingComparisonCount}");
        sb.AppendLine($"Process Relations: {result.ProcessRelations.Count}");
        sb.AppendLine($"Linked Processes: {result.LinkedProcessCount}");

        sb.AppendLine($"Evidence Limit Reached: {result.EvidenceLimitReached}");
        sb.AppendLine($"Comparison Limit Reached: {result.ComparisonLimitReached}");

        sb.AppendLine($"Execution Session Verified: {result.ExecutionSessionVerified}");
        sb.AppendLine($"Evidence Integrity Verified: {result.EvidenceIntegrityVerified}");
        sb.AppendLine($"Unauthorized Privilege Escalation Verified: {result.UnauthorizedPrivilegeEscalationVerified}");
        sb.AppendLine($"Risk Verdict Changed: {result.RiskVerdictChanged}");

        return sb.ToString();
    }

    public static string Format(
        DynamicEvidenceAnalysisResult result)
    {
        var sb = new StringBuilder();

        sb.AppendLine("========== DYNAMIC EVIDENCE ANALYSIS ==========");
        sb.AppendLine(FormatSummary(result));

        sb.AppendLine($"Analysis Started UTC: {result.AnalysisStartedUtc:O}");
        sb.AppendLine($"Analysis Ended UTC: {result.AnalysisEndedUtc:O}");

        sb.AppendLine();
        sb.AppendLine("[EVIDENCE INVENTORY]");

        // 원본 명령줄이나 민감한 속성은 추가 출력하지 않음
        foreach (var item in result.Evidence.Take(200))
        {
            sb.AppendLine(
                $"ID: {Safe(item.EvidenceId)} | " +
                $"Source: {item.Source} | Status: {item.Status}");
        }

        if (result.EvidenceCount > 200)
        {
            sb.AppendLine("Evidence display limited to 200 entries.");
        }

        sb.AppendLine();
        sb.AppendLine("[EVIDENCE COMPARISONS]");

        foreach (var item in result.Comparisons.Take(200))
        {
            sb.AppendLine(
                $"{item.FirstSource} / {item.SecondSource}");

            sb.AppendLine(
                $"Evidence IDs: {Safe(item.FirstEvidenceId)} / " +
                Safe(item.SecondEvidenceId));

            sb.AppendLine($"Status: {item.Status}");
            sb.AppendLine($"Matches: {item.MatchCount}");
            sb.AppendLine($"Mismatches: {item.MismatchCount}");
            sb.AppendLine($"Reason: {Safe(item.Reason)}");
            sb.AppendLine();
        }

        if (result.Comparisons.Count > 200)
        {
            sb.AppendLine("Comparison display limited to 200 entries.");
        }

        sb.AppendLine("[PROCESS RELATION STATUS]");

        foreach (var group in result.ProcessRelations.GroupBy(x => x.Status))
        {
            sb.AppendLine($"{group.Key}: {group.Count()}");
        }

        sb.AppendLine();
        sb.AppendLine("[TIMELINE ANALYSIS]");
        sb.AppendLine($"Timeline Generated: {result.Timeline != null}");

        sb.AppendLine();
        sb.AppendLine("[DYNAMIC EVIDENCE LIMITATIONS]");

        foreach (string limitation in result.Limitations)
        {
            sb.AppendLine("- " + Safe(limitation));
        }

        return sb.ToString();
    }

    // 외부 증거의 제어문자가 출력 구조를 변경하지 않도록 처리
    private static string Safe(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return "";

        return string.Concat(
            value.Select(c =>
                char.IsControl(c)
                    ? $"\\u{(int)c:X4}"
                    : c.ToString()));
    }
}
