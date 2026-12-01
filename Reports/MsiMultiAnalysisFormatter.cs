using System;
using System.Linq;
using System.Text;
using System.Globalization;

namespace MSIRiskAnalyzer;

// 다중 MSI 분석 결과의 공통 보고서 포매터
public static class MsiMultiAnalysisFormatter
{
    // GUI 및 보고서에서 공통으로 사용할 요약 정보
    public static string FormatSummary(
        MsiMultiAnalysisResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        var sb = new StringBuilder();

        sb.AppendLine("MULTI-MSI COMPARISON ANALYSIS");
        sb.AppendLine(new string('=', 65));

        sb.AppendLine($"Analysis Status: {result.Status}");
        sb.AppendLine($"Reason: {Safe(result.Reason)}");
        sb.AppendLine($"Comparison Mode: {result.ComparisonMode}");

        sb.AppendLine(
            $"Completed UTC: {FormatTime(result.CompletedUtc)}");

        sb.AppendLine(
            $"ACL Analysis Requested: {result.AclAnalysisRequested}");

        sb.AppendLine(
            $"Requested Packages: {result.RequestedPackageCount}");

        sb.AppendLine(
            $"Analyzed Packages: {result.Packages.Count}");

        sb.AppendLine(
            $"Invalid Inputs: {result.InvalidInputCount}");

        sb.AppendLine(
            $"Duplicate Inputs: {result.DuplicateInputCount}");

        sb.AppendLine(
            $"Skipped Inputs: {result.SkippedInputCount}");

        sb.AppendLine(
            $"Package Limit Reached: {result.PackageLimitReached}");

        sb.AppendLine(
            $"Comparison Limit Reached: {result.ComparisonLimitReached}");

        sb.AppendLine(
            $"Baseline Package ID: {result.BaselinePackageAnalysisId}");

        sb.AppendLine(
            $"Comparison Pairs: {result.Comparisons.Count}");

        sb.AppendLine(
            $"Comparison Items: {result.Comparisons.Sum(x => x.ComparisonCount)}");

        sb.AppendLine(
            $"Observation Differences: {result.Comparisons.Sum(x => x.ObservationDifferenceCount)}");

        sb.AppendLine(
            $"Coverage Differences: {result.Comparisons.Sum(x => x.CoverageDifferenceCount)}");

        sb.AppendLine(
            $"Unavailable Observations: {result.Comparisons.Sum(x => x.UnavailableCount)}");

        sb.AppendLine();
        sb.AppendLine("[PACKAGE STATUS COUNTS]");

        foreach (var group in result.Packages
            .GroupBy(x => x.Status)
            .OrderBy(x => x.Key))
        {
            sb.AppendLine($"{group.Key}: {group.Count()}");
        }

        sb.AppendLine();
        sb.AppendLine("[COMPARISON STATUS COUNTS]");

        foreach (var group in result.Comparisons
            .GroupBy(x => x.Status)
            .OrderBy(x => x.Key))
        {
            sb.AppendLine($"{group.Key}: {group.Count()}");
        }

        return sb.ToString();
    }

    // 패키지별 상세 분석 및 비교 결과
    public static string Format(
        MsiMultiAnalysisResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        var sb = new StringBuilder();

        sb.AppendLine("[PACKAGE INVENTORY]");
        sb.AppendLine(new string('-', 65));

        for (int i = 0; i < result.Packages.Count; i++)
        {
            AppendPackage(
                sb,
                result.Packages[i],
                i + 1);
        }

        sb.AppendLine();
        sb.AppendLine("[PACKAGE COMPARISONS]");
        sb.AppendLine(new string('-', 65));

        for (int i = 0; i < result.Comparisons.Count; i++)
        {
            AppendComparison(
                sb,
                result.Comparisons[i],
                i + 1);
        }

        sb.AppendLine();
        sb.AppendLine("[SESSION WARNINGS]");

        if (result.Warnings.Count == 0)
        {
            sb.AppendLine("No session warnings recorded.");
        }

        foreach (string warning in result.Warnings)
        {
            sb.AppendLine("- " + Safe(warning));
        }

        sb.AppendLine();
        sb.AppendLine("[VERIFICATION BOUNDARIES]");

        sb.AppendLine("MSI Execution Performed: False");
        sb.AppendLine("CustomAction Execution Performed: False");
        sb.AppendLine("Unauthorized Privilege Escalation Verified: False");
        sb.AppendLine("Risk Verdict Changed: False");

        return sb.ToString();
    }

    // 개별 MSI 패키지의 관측 정보 출력
    private static void AppendPackage(
        StringBuilder sb,
        MsiPackageAnalysisResult package,
        int index)
    {
        sb.AppendLine();
        sb.AppendLine($"========== PACKAGE {index} ==========");

        sb.AppendLine(
            $"Package Analysis ID: {package.PackageAnalysisId}");

        sb.AppendLine(
            $"Requested Path: {Safe(package.RequestedPath)}");

        sb.AppendLine(
            $"MSI Path: {Safe(package.MsiPath)}");

        sb.AppendLine(
            $"Analysis Status: {package.Status}");

        sb.AppendLine(
            $"Reason: {Safe(package.Reason)}");

        sb.AppendLine(
            $"Completed UTC: {FormatTime(package.CompletedUtc)}");

        sb.AppendLine(
            $"Database Opened: {package.DatabaseOpened}");

        sb.AppendLine(
            $"Analysis Computer: {Safe(package.AnalysisComputer)}");

        sb.AppendLine(
            $"Analysis User: {Safe(package.AnalysisUser)}");

        sb.AppendLine(
            $"Administrator: {Optional(package.IsAdministrator)}");

        sb.AppendLine();
        sb.AppendLine("[PACKAGE IDENTITY]");

        sb.AppendLine(
            $"Identity Status: {package.IdentityStatus}");

        sb.AppendLine(
            $"Product Name: {Safe(package.ProductName)}");

        sb.AppendLine(
            $"Product Version: {Safe(package.ProductVersion)}");

        sb.AppendLine(
            $"Product Code: {Optional(package.ProductCode)}");

        sb.AppendLine(
            $"Upgrade Code: {Optional(package.UpgradeCode)}");

        sb.AppendLine();
        sb.AppendLine("[PACKAGE HASH EVIDENCE]");

        sb.AppendLine(
            $"Initial Hash Status: {package.InitialHash?.Status.ToString() ?? "NotCollected"}");

        sb.AppendLine(
            $"Initial SHA-256: {Safe(package.InitialHash?.Sha256)}");

        sb.AppendLine(
            $"Final Hash Status: {package.FinalHash?.Status.ToString() ?? "NotCollected"}");

        sb.AppendLine(
            $"Final SHA-256: {Safe(package.FinalHash?.Sha256)}");

        sb.AppendLine(
            $"Package Hashes Matched: {package.PackageHashesMatched}");

        sb.AppendLine(
            $"Package Content Changed: {package.PackageContentChanged}");

        sb.AppendLine();
        sb.AppendLine("[TABLE COLLECTION]");

        AppendTable(sb, package.Properties);
        AppendTable(sb, package.Directories);
        AppendTable(sb, package.Components);
        AppendTable(sb, package.Files);
        AppendTable(sb, package.CustomActions);

        sb.AppendLine(
            $"Structure Collection Complete: {package.StructureCollectionComplete}");

        sb.AppendLine();
        sb.AppendLine("[ACTION ANALYSIS COVERAGE]");

        sb.AppendLine(
            $"Action Analysis Status: {package.ActionAnalysisStatus}");

        sb.AppendLine(
            $"CustomAction Count: {package.CustomActionCount}");

        sb.AppendLine(
            $"Action Analysis Count: {package.ActionAnalysisCount}");

        sb.AppendLine(
            $"Detailed Path Analysis Count: {package.DetailedPathAnalysisCount}");

        sb.AppendLine(
            $"ACL Analysis Requested: {package.AclAnalysisRequested}");

        sb.AppendLine();
        sb.AppendLine("[OBSERVED RISK INDICATORS]");

        sb.AppendLine(
            $"Elevated Candidates: {package.ElevatedCandidateCount}");

        sb.AppendLine(
            $"Potential Risk Indicators: {package.PotentialRiskCount}");

        sb.AppendLine(
            $"Review Required Indicators: {package.ReviewRequiredCount}");

        sb.AppendLine(
            $"Writable Indicators: {package.WritableIndicatorCount}");

        sb.AppendLine(
            "Note: Zero observed indicators does not establish security.");

        sb.AppendLine();
        sb.AppendLine("[ACTION OBSERVATIONS]");

        // 원본 실행 명령과 해석된 경로는 직접 출력하지 않음
        for (int i = 0; i < package.ActionResults.Count; i++)
        {
            var action = package.ActionResults[i];

            sb.AppendLine($"Action Observation: {i + 1}");
            sb.AppendLine($"  Collection Status: {action.Status}");

            if (action.RiskAnalysis is null)
            {
                sb.AppendLine("  Risk Analysis: Unavailable");
                continue;
            }

            var risk = action.RiskAnalysis;

            sb.AppendLine(
                $"  Analysis Status: {risk.AnalysisStatus}");

            sb.AppendLine(
                $"  Elevated Candidate: {risk.IsElevatedCandidate}");

            sb.AppendLine(
                $"  Risk Indicator: {risk.Risk}");

            sb.AppendLine(
                $"  ACL Indicator: {risk.Acl}");

            sb.AppendLine(
                $"  Detailed ACL Linked: {risk.DetailedAclEvidenceLinked}");
        }

        sb.AppendLine();
        sb.AppendLine("[PACKAGE WARNINGS]");

        foreach (string warning in package.Warnings)
        {
            sb.AppendLine("- " + Safe(warning));
        }
    }

    // 테이블 상태 및 관측 레코드 개수 출력
    private static void AppendTable<T>(
        StringBuilder sb,
        MsiPackageTableResult<T> table)
    {
        sb.AppendLine(
            $"{Safe(table.TableName)}: " +
            $"{table.Status}, " +
            $"Records={table.RecordCount}, " +
            $"Complete={table.CollectionComplete}");
    }

    // 패키지 쌍별 비교 결과 출력
    private static void AppendComparison(
        StringBuilder sb,
        MsiPackageComparisonResult comparison,
        int index)
    {
        sb.AppendLine();
        sb.AppendLine($"========== COMPARISON {index} ==========");

        sb.AppendLine(
            $"Left Package ID: {comparison.LeftPackageAnalysisId}");

        sb.AppendLine(
            $"Right Package ID: {comparison.RightPackageAnalysisId}");

        sb.AppendLine(
            $"Left Package Path: {Safe(comparison.LeftPackagePath)}");

        sb.AppendLine(
            $"Right Package Path: {Safe(comparison.RightPackagePath)}");

        sb.AppendLine(
            $"Comparison Status: {comparison.Status}");

        sb.AppendLine(
            $"Reason: {Safe(comparison.Reason)}");

        sb.AppendLine(
            $"Identity Relation: {comparison.IdentityRelation}");

        sb.AppendLine(
            $"Identity Reason: {Safe(comparison.IdentityReason)}");

        sb.AppendLine(
            $"Content Hashes Matched: {Optional(comparison.ContentHashesMatched)}");

        sb.AppendLine(
            $"Product Codes Matched: {Optional(comparison.ProductCodesMatched)}");

        sb.AppendLine(
            $"Upgrade Codes Matched: {Optional(comparison.UpgradeCodesMatched)}");

        sb.AppendLine(
            $"Product Versions Matched: {Optional(comparison.ProductVersionsMatched)}");

        sb.AppendLine(
            $"Analysis Contexts Matched: {Optional(comparison.AnalysisContextsMatched)}");

        sb.AppendLine(
            $"Comparison Limit Reached: {comparison.ComparisonLimitReached}");

        sb.AppendLine();
        sb.AppendLine("[COMPARISON STATISTICS]");

        sb.AppendLine(
            $"Comparison Items: {comparison.ComparisonCount}");

        sb.AppendLine(
            $"Matched Items: {comparison.Items.Count(x => x.Status == MsiPackageComparisonItemStatus.Match)}");

        sb.AppendLine(
            $"Observation Differences: {comparison.ObservationDifferenceCount}");

        sb.AppendLine(
            $"Coverage Differences: {comparison.CoverageDifferenceCount}");

        sb.AppendLine(
            $"Unavailable Items: {comparison.UnavailableCount}");

        sb.AppendLine(
            $"CustomAction Differences: {comparison.CustomActionDifferenceCount}");

        sb.AppendLine(
            $"Execution Attribute Differences: {comparison.ExecutionAttributeDifferenceCount}");

        sb.AppendLine(
            $"ACL Differences: {comparison.AclDifferenceCount}");

        sb.AppendLine(
            $"Risk Indicator Differences: {comparison.RiskIndicatorDifferenceCount}");

        sb.AppendLine();
        sb.AppendLine("[CATEGORY STATISTICS]");

        foreach (var group in comparison.Items
            .GroupBy(x => x.Category)
            .OrderBy(x => x.Key))
        {
            sb.AppendLine(
                $"{group.Key}: " +
                $"Total={group.Count()}, " +
                $"Differences={group.Count(x => x.IsDifference)}, " +
                $"Matched={group.Count(x => x.Status == MsiPackageComparisonItemStatus.Match)}");
        }

        sb.AppendLine();
        sb.AppendLine("[DETAILED COMPARISON OBSERVATIONS]");

        int number = 0;

        foreach (var item in comparison.Items)
        {
            number++;

            sb.AppendLine(
                $"[{number}] {item.Category} / {Safe(item.Name)}");

            // MSI에서 가져온 레코드 키는 출력하지 않음
            sb.AppendLine("  Record Key: (protected)");

            sb.AppendLine(
                $"  Status: {item.Status}");

            bool allowValues = CanDisplayValues(item);

            sb.AppendLine(
                $"  Left: {(allowValues ? Safe(item.LeftValue) : "(protected)")}");

            sb.AppendLine(
                $"  Right: {(allowValues ? Safe(item.RightValue) : "(protected)")}");

            sb.AppendLine(
                $"  Reason: {Safe(item.Reason)}");
        }

        sb.AppendLine();
        sb.AppendLine("[COMPARISON WARNINGS]");

        foreach (string warning in comparison.Warnings)
        {
            sb.AppendLine("- " + Safe(warning));
        }
    }

    // 허용 목록을 사용하여 원본 MSI 문자열의 노출 제한
    private static bool CanDisplayValues(
        MsiPackageComparisonItem item)
    {
        return item.Category switch
        {
            MsiPackageComparisonCategory.AnalysisCoverage =>
                item.Name is "AnalysisStatus"
                    or "CollectionStatus"
                    or "ActionAnalysisStatus"
                    or "RiskAnalysisStatus"
                    or "DetailedAclEvidenceLinked",

            MsiPackageComparisonCategory.PackageHash =>
                item.Name == "SHA-256",

            MsiPackageComparisonCategory.Identity =>
                item.Name is "ProductCode"
                    or "UpgradeCode",

            MsiPackageComparisonCategory.Directory =>
                item.Name is "TablePresence"
                    or "RecordCount"
                    or "RecordPresence",

            MsiPackageComparisonCategory.Component =>
                item.Name is "TablePresence"
                    or "RecordCount"
                    or "RecordPresence"
                    or "Attributes",

            MsiPackageComparisonCategory.File =>
                item.Name is "TablePresence"
                    or "RecordCount"
                    or "RecordPresence"
                    or "FileSize"
                    or "Attributes"
                    or "Sequence",

            MsiPackageComparisonCategory.CustomAction =>
                item.Name is "Type"
                    or "TablePresence"
                    or "RecordCount"
                    or "RecordPresence"
                    or "SequenceEntryCount",

            MsiPackageComparisonCategory.ExecutionAttributes =>
                item.Name is "BaseType"
                    or "ActionKind"
                    or "InScriptFlag"
                    or "NoImpersonateFlag"
                    or "ExecutionMode"
                    or "ElevatedCandidate"
                    or "ExecutionModeValid",

            MsiPackageComparisonCategory.Acl =>
                item.Name == "AclStatus",

            MsiPackageComparisonCategory.RiskIndicator =>
                item.Name is "Risk"
                    or "ElevatedCandidateCount"
                    or "PotentialRiskCount"
                    or "ReviewRequiredCount"
                    or "WritableIndicatorCount",

            _ => false
        };
    }

    // 전체 분석 제한 사항 출력
    public static string FormatLimitations(
        MsiMultiAnalysisResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        var sb = new StringBuilder();

        var limitations = result.Limitations
            .Concat(result.Packages.SelectMany(x => x.Limitations))
            .Concat(result.Comparisons.SelectMany(x => x.Limitations))
            .Distinct(StringComparer.Ordinal);

        foreach (string limitation in limitations)
        {
            sb.AppendLine("- " + Safe(limitation));
        }

        sb.AppendLine(
            "- Observed differences do not establish an overall risk ranking.");

        sb.AppendLine(
            "- Missing evidence does not establish package security.");

        sb.AppendLine(
            "- Sensitive raw table values are omitted from comparison output.");

        sb.AppendLine(
            "- Package paths, product names and analysis account names remain visible.");

        sb.AppendLine(
            "- The report does not verify unauthorized privilege escalation.");

        return sb.ToString();
    }

    // 증거 부족 상태를 일반적인 False와 구분
    private static string Optional<T>(T? value)
        where T : struct
    {
        return value.HasValue
            ? value.Value.ToString() ?? ""
            : "Unavailable";
    }

    // UTC 시간의 출력 형식 통일
    private static string FormatTime(
        DateTimeOffset? value)
    {
        return value.HasValue
            ? value.Value.ToUniversalTime()
                .ToString("O", CultureInfo.InvariantCulture)
            : "Unavailable";
    }

    // 외부 문자열의 제어문자 및 방향 제어문자 보호
    private static string Safe(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return "(unavailable)";

        return string.Concat(value.Select(c =>
            char.IsControl(c) ||
            char.GetUnicodeCategory(c) == UnicodeCategory.Format ||
            char.GetUnicodeCategory(c) == UnicodeCategory.LineSeparator ||
            char.GetUnicodeCategory(c) == UnicodeCategory.ParagraphSeparator
                ? $"\\u{(int)c:X4}"
                : c.ToString()));
    }
}
