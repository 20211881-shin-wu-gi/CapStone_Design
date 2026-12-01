using System;
using System.Linq;
using System.Text;

namespace MSIRiskAnalyzer;

// 무결성 분석 결과의 GUI 및 보고서 공통 출력
public static class EvidenceIntegrityFormatter
{
    public static string FormatSummary(
        EvidenceIntegritySessionResult result)
    {
        var sb = new StringBuilder();

        sb.AppendLine($"Status: {result.Status}");
        sb.AppendLine($"Reason: {Safe(result.Reason)}");
        sb.AppendLine($"Session ID: {result.SessionId}");

        sb.AppendLine($"Target Count: {result.TargetCount}");
        sb.AppendLine($"Comparison Count: {result.ComparisonCount}");
        sb.AppendLine($"Match Count: {result.MatchCount}");
        sb.AppendLine($"Mismatch Count: {result.MismatchCount}");
        sb.AppendLine($"Unavailable Count: {result.UnavailableCount}");
        sb.AppendLine($"Invalid Count: {result.InvalidCount}");
        sb.AppendLine($"Access Restricted Comparisons: {result.AccessRestrictedCount}");
        sb.AppendLine($"Metadata Differences: {result.MetadataDifferenceCount}");

        if (result.Session != null)
        {
            var session = result.Session;

            sb.AppendLine($"Requested Targets: {session.RequestedTargetCount}");
            sb.AppendLine($"Invalid Targets: {session.InvalidTargetCount}");
            sb.AppendLine($"Duplicate Targets: {session.DuplicateTargetCount}");
            sb.AppendLine($"Target Limit Reached: {session.TargetLimitReached}");

            sb.AppendLine($"Collected Baselines: {session.CollectedBaselineCount}");
            sb.AppendLine($"Unavailable Baselines: {session.UnavailableBaselineCount}");

            sb.AppendLine($"Baseline Completed UTC: {session.BaselineCompletedUtc:O}");
            sb.AppendLine($"Baseline Persisted: {session.Persisted}");
        }

        sb.AppendLine($"All Baseline Contents Matched: {result.AllBaselineContentsMatched}");
        sb.AppendLine($"Content Changes Detected: {result.ContentChangesDetected}");
        sb.AppendLine($"Evidence Integrity Verified: {result.EvidenceIntegrityVerified}");
        sb.AppendLine($"Evidence Authenticity Verified: {result.EvidenceAuthenticityVerified}");
        sb.AppendLine($"Historical Execution Content Verified: {result.HistoricalExecutionContentVerified}");
        sb.AppendLine($"File Identity Verified: {result.FileIdentityVerified}");
        sb.AppendLine($"File Content Modified: {result.FileContentModified}");
        sb.AppendLine($"Unauthorized Privilege Escalation Verified: {result.UnauthorizedPrivilegeEscalationVerified}");
        sb.AppendLine($"Risk Verdict Changed: {result.RiskVerdictChanged}");

        return sb.ToString();
    }

    public static string Format(
        EvidenceIntegritySessionResult result)
    {
        var sb = new StringBuilder();

        sb.AppendLine("========== EVIDENCE FILE INTEGRITY ==========");
        sb.AppendLine(FormatSummary(result));

        sb.AppendLine($"Analysis Started UTC: {result.AnalysisStartedUtc:O}");
        sb.AppendLine($"Analysis Completed UTC: {result.AnalysisCompletedUtc:O}");

        sb.AppendLine();
        sb.AppendLine("[BASELINE SNAPSHOTS]");

        if (result.Session != null)
        {
            foreach (var baseline in result.Session.Baselines)
            {
                AppendSnapshot(sb, baseline);
            }
        }

        sb.AppendLine();
        sb.AppendLine("[INTEGRITY COMPARISONS]");

        if (result.ComparisonCount == 0)
        {
            sb.AppendLine("No comparisons performed.");
        }

        foreach (var comparison in result.Comparisons)
        {
            sb.AppendLine($"Status: {comparison.Status}");
            sb.AppendLine($"Reason: {Safe(comparison.Reason)}");
            sb.AppendLine($"Baseline ID: {comparison.Baseline?.SnapshotId}");
            sb.AppendLine($"Comparison UTC: {comparison.ComparisonTimeUtc:O}");

            sb.AppendLine($"Comparison Performed: {comparison.ComparisonPerformed}");
            sb.AppendLine($"Path Matched: {comparison.PathMatched}");
            sb.AppendLine($"File Kind Matched: {comparison.FileKindMatched}");
            sb.AppendLine($"Algorithm Matched: {comparison.AlgorithmMatched}");
            sb.AppendLine($"Chronology Validated: {comparison.ChronologyValidated}");

            sb.AppendLine($"Hash Matched: {FormatNullable(comparison.HashMatched)}");
            sb.AppendLine($"File Size Matched: {FormatNullable(comparison.FileSizeMatched)}");
            sb.AppendLine($"Last Write Time Matched: {FormatNullable(comparison.LastWriteTimeMatched)}");

            if (comparison.Current != null)
            {
                AppendSnapshot(sb, comparison.Current);
            }
            else
            {
                sb.AppendLine("Current Snapshot: Unavailable");
            }

            sb.AppendLine();
        }

        sb.AppendLine("[INTEGRITY LIMITATIONS]");
        sb.AppendLine(FormatLimitations(result));

        return sb.ToString();
    }

    public static string FormatLimitations(
        EvidenceIntegritySessionResult result)
    {
        return string.Join(
            Environment.NewLine,
            result.Limitations.Select(x => "- " + Safe(x)));
    }

    private static void AppendSnapshot(
        StringBuilder sb,
        EvidenceSnapshot snapshot)
    {
        sb.AppendLine($"Snapshot ID: {snapshot.SnapshotId}");
        sb.AppendLine($"Role: {snapshot.Role}");
        sb.AppendLine($"File Kind: {snapshot.FileKind}");
        sb.AppendLine($"Path: {Safe(snapshot.FilePath)}");

        sb.AppendLine($"Collection Status: {snapshot.CollectionStatus}");
        sb.AppendLine($"Collection Reason: {Safe(snapshot.CollectionReason)}");
        sb.AppendLine($"Algorithm: {snapshot.Algorithm}");

        sb.AppendLine(
            $"SHA-256: {(snapshot.HashCollected ? snapshot.Sha256 : "Unavailable")}");

        sb.AppendLine($"File Size: {snapshot.FileSize?.ToString() ?? "Unknown"}");
        sb.AppendLine($"Bytes Read: {snapshot.BytesRead}");
        sb.AppendLine($"Last Write UTC: {snapshot.LastWriteTimeUtc:O}");
        sb.AppendLine($"Collection Started UTC: {snapshot.CollectionStartedUtc:O}");
        sb.AppendLine($"Collection Completed UTC: {snapshot.CollectionCompletedUtc:O}");

        sb.AppendLine($"Path Validated: {snapshot.PathValidated}");
        sb.AppendLine($"Metadata Consistent: {snapshot.MetadataConsistent}");
        sb.AppendLine($"Hash Collected: {snapshot.HashCollected}");
        sb.AppendLine();
    }

    private static string FormatNullable(bool? value)
    {
        return value.HasValue
            ? value.Value.ToString()
            : "NotCompared";
    }

    // 외부 경로의 제어문자에 의한 출력 구조 변경 방지
    private static string Safe(string? value)
    {
        return string.Concat(
            (value ?? "").Select(c =>
                char.IsControl(c)
                    ? $"\\u{(int)c:X4}"
                    : c.ToString()));
    }
}
