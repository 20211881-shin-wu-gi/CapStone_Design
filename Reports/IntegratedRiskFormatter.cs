using System.Text;
using System.Globalization;

namespace MSIRiskAnalyzer;

// 통합 위험 판정 결과를 읽기 쉬운 보고서로 변환
public static class IntegratedRiskFormatter
{
    public const int MaxDisplayValueLength = 4096;

    public static string FormatSummary(
        IntegratedRiskAnalysisResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        var sb = new StringBuilder();

        AppendSection(sb, "INTEGRATED RISK SUMMARY");

        Append(sb, "Analysis ID", result.AnalysisId);
        Append(sb, "Rule Set Version", result.RuleSetVersion);
        Append(sb, "Analysis Status", result.Status);
        Append(sb, "Integrated Risk", result.Risk);
        Append(sb, "Evidence Level", result.EvidenceLevel);
        Append(sb, "Applied Rule ID", result.AppliedRuleId);
        Append(sb, "Decision Reason", result.Reason);

        sb.AppendLine();

        Append(sb, "Input Actions", result.InputActionCount);
        Append(sb, "Analyzed Actions", result.ActionCount);

        Append(sb, "Static Analysis Completed Actions",
            result.StaticAnalysisCompletedActionCount);
        Append(sb, "Action Inventory Complete",
            result.ActionInventoryComplete);

        Append(sb, "Supported Risk Actions",
            result.SupportedRiskCount);

        Append(sb, "Potential Risk Actions",
            result.PotentialRiskCount);

        Append(sb, "Review Required Actions",
            result.ReviewRequiredCount);

        Append(sb, "Insufficient Evidence Actions",
            result.InsufficientEvidenceCount);

        Append(sb, "No Risk Indicators Observed Actions",
            result.NoRiskIndicatorsObservedCount);

        sb.AppendLine();

        Append(sb, "Unauthorized Privilege Escalation Verified",
            result.UnauthorizedPrivilegeEscalationVerified);

        Append(sb, "Legacy Risk Verdict Changed",
            result.LegacyRiskVerdictChanged);

        sb.AppendLine();
        sb.AppendLine(DescribeRisk(result.Risk));

        return sb.ToString();
    }

    public static string Format(
        IntegratedRiskAnalysisResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        var sb = new StringBuilder();

        AppendSection(sb, "INTEGRATED MSI RISK ANALYSIS");

        AppendSection(sb, "ANALYSIS INFORMATION");

        Append(sb, "Analysis ID", result.AnalysisId);
        Append(sb, "MSI Path", result.MsiPath);
        Append(sb, "Product Name", result.ProductName);
        Append(sb, "Product Version", result.ProductVersion);
        Append(sb, "Product Code", result.ProductCode);
        Append(sb, "Rule Set Version", result.RuleSetVersion);

        Append(sb, "Analysis Started UTC",
            result.AnalysisStartedUtc);

        Append(sb, "Analysis Completed UTC",
            result.AnalysisCompletedUtc);

        sb.AppendLine();
        sb.AppendLine(FormatSummary(result));

        AppendCoverage(sb, result);

        AppendSection(sb, "DETAILED ACTION ANALYSIS");

        if (result.Actions.Count == 0)
        {
            sb.AppendLine(
                "No individual CustomAction results are available.");

            sb.AppendLine(
                "Refer to the analysis coverage and package decision.");

            sb.AppendLine();
        }

        for (int i = 0; i < result.Actions.Count; i++)
        {
            AppendAction(sb, result.Actions[i], i + 1);
        }

        AppendExecutionBoundary(sb, result);

        AppendSection(sb, "RECOMMENDED CHECKS");

        AppendItems(sb, result.RecommendedChecks);

        AppendSection(sb, "ANALYSIS LIMITATIONS");

        sb.AppendLine(FormatLimitations(result));

        return sb.ToString();
    }

    private static void AppendCoverage(
        StringBuilder sb,
        IntegratedRiskAnalysisResult result)
    {
        AppendSection(sb, "ANALYSIS COVERAGE");

        Append(sb, "Input Action Count",
            result.InputActionCount);

        Append(sb, "Analyzed Action Count",
            result.ActionCount);

        Append(sb, "Completed Action Count",
            result.CompletedActionCount);

        Append(sb, "Not Analyzed Count",
            result.NotAnalyzedCount);

        Append(sb, "Invalid Input Count",
            result.InvalidInputCount);

        Append(sb, "Duplicate Input Count",
            result.DuplicateInputCount);

        Append(sb, "Access Restricted Action Count",
            result.AccessRestrictedActionCount);

        Append(sb, "Conflicting Action Count",
            result.ConflictingActionCount);

        Append(sb, "Action Inventory Complete",
            result.ActionInventoryComplete);

        Append(sb, "All Actions Analyzed",
            result.AllActionsAnalyzed);

        Append(sb, "Action Limit Reached",
            result.ActionLimitReached);

        Append(sb, "Evidence Limit Reached",
            result.EvidenceLimitReached);

        Append(sb, "Comparison Limit Reached",
            result.ComparisonLimitReached);

        Append(sb, "Total Evidence Count",
            result.Actions.Sum(x => (long)x.EvidenceCount));

        sb.AppendLine();

        if (!result.ActionInventoryComplete ||
            result.ActionLimitReached ||
            result.EvidenceLimitReached ||
            result.ComparisonLimitReached)
        {
            sb.AppendLine(
                "WARNING: The complete analysis scope has not been established.");

            sb.AppendLine(
                "The package decision does not cover all possible risk conditions.");

            sb.AppendLine();
        }
    }

    private static void AppendAction(
        StringBuilder sb,
        IntegratedRiskActionResult action,
        int index)
    {
        sb.AppendLine(
            $"---------------- ACTION {index} ----------------");

        Append(sb, "Action Name", action.ActionName);
        Append(sb, "Action Type", action.ActionType);
        Append(sb, "MSI Path", action.MsiPath);
        Append(sb, "Product Code", action.ProductCode);

        sb.AppendLine();
        sb.AppendLine("[Legacy Analysis]");

        Append(sb, "Legacy Analysis Status",
            action.LegacyAnalysisStatus);

        Append(sb, "Legacy Risk", action.LegacyRisk);
        Append(sb, "Legacy ACL Based Risk",
            action.LegacyAclBasedRisk);

        Append(sb, "Legacy ACL Status", action.LegacyAcl);

        Append(sb, "Legacy Verification",
            action.LegacyVerification);

        sb.AppendLine();
        sb.AppendLine("[Integrated Analysis]");

        Append(sb, "Analysis Status", action.AnalysisStatus);
        Append(sb, "Integrated Risk", action.Risk);
        Append(sb, "Evidence Level", action.EvidenceLevel);
        Append(sb, "Applied Rule ID", action.AppliedRuleId);
        Append(sb, "Decision Reason", action.Reason);

        Append(sb, "Execution Mode Valid",
            action.IsExecutionModeValid);

        Append(sb, "Elevated Execution Candidate",
            action.IsElevatedCandidate);

        Append(sb, "Execution Evidence Status",
            action.ExecutionStatus);

        Append(sb, "All Required Conditions Satisfied",
            action.AllRequiredConditionsSatisfied);

        sb.AppendLine(DescribeRisk(action.Risk));

        sb.AppendLine();
        sb.AppendLine("[Evidence Summary]");

        Append(sb, "Evidence Count",
            action.EvidenceCount);

        Append(sb, "Insufficient Evidence Count",
            action.InsufficientEvidenceCount);

        Append(sb, "Invalid Evidence Count",
            action.InvalidEvidenceCount);

        Append(sb, "Conflicting Evidence Count",
            action.ConflictingEvidenceCount);

        Append(sb, "Access Restricted Evidence Count",
            action.AccessRestrictedEvidenceCount);

        // 개별 증거의 출처와 연결 상태를 출력
        for (int i = 0; i < action.Evidence.Count; i++)
        {
            AppendEvidence(
                sb,
                action.Evidence[i],
                i + 1);
        }

        sb.AppendLine();
        sb.AppendLine("[Action Verification Boundary]");

        Append(sb, "Legacy Risk Verdict Changed",
            action.LegacyRiskVerdictChanged);

        Append(sb, "Execution Session Verified",
            action.ExecutionSessionVerified);

        Append(sb, "Evidence Authenticity Verified",
            action.EvidenceAuthenticityVerified);

        Append(sb, "Unauthorized Privilege Escalation Verified",
            action.UnauthorizedPrivilegeEscalationVerified);

        Append(sb, "File Content Modified",
            action.FileContentModified);

        sb.AppendLine();
        sb.AppendLine("[Action Recommended Checks]");

        AppendItems(sb, action.RecommendedChecks);

        sb.AppendLine("[Action Limitations]");

        AppendItems(sb, action.Limitations);
    }

    private static void AppendEvidence(
        StringBuilder sb,
        IntegratedRiskEvidence evidence,
        int index)
    {
        sb.AppendLine();
        sb.AppendLine($"[Evidence {index}]");

        Append(sb, "Evidence Kind", evidence.Kind);
        Append(sb, "Evidence Source", evidence.Source);
        Append(sb, "Evidence Status", evidence.Status);
        Append(sb, "Reason", evidence.Reason);

        Append(sb, "Source Evidence ID",
            evidence.SourceEvidenceId);

        Append(sb, "Source Reference",
            evidence.SourceReference);

        Append(sb, "MSI Path", evidence.MsiPath);
        Append(sb, "Product Code", evidence.ProductCode);
        Append(sb, "Action Name", evidence.ActionName);
        Append(sb, "Target Path", evidence.TargetPath);

        Append(sb, "Observed At UTC",
            evidence.ObservedAtUtc);

        Append(sb, "Required Condition",
            evidence.IsRequired);

        Append(sb, "Condition Satisfied",
            evidence.ConditionSatisfied);

        Append(sb, "Package Identity Linked",
            evidence.PackageIdentityLinked);

        Append(sb, "Action Identity Linked",
            evidence.ActionIdentityLinked);

        Append(sb, "Target Identity Linked",
            evidence.TargetIdentityLinked);

        Append(sb, "Historical Evidence",
            evidence.IsHistoricalEvidence);

        Append(sb, "Estimated Path",
            evidence.IsEstimatedPath);
    }

    private static void AppendExecutionBoundary(
        StringBuilder sb,
        IntegratedRiskAnalysisResult result)
    {
        AppendSection(sb, "EXECUTION AND VERIFICATION BOUNDARY");

        Append(sb, "Package Executed",
            result.PackageExecuted);

        Append(sb, "File Content Modified",
            result.FileContentModified);

        Append(sb, "Legacy Risk Verdict Changed",
            result.LegacyRiskVerdictChanged);

        Append(sb, "Execution Session Verified",
            result.ExecutionSessionVerified);

        Append(sb, "Evidence Authenticity Verified",
            result.EvidenceAuthenticityVerified);

        Append(sb, "Unauthorized Privilege Escalation Verified",
            result.UnauthorizedPrivilegeEscalationVerified);

        sb.AppendLine();

        sb.AppendLine(
            "Historical SYSTEM execution does not establish unauthorized privilege escalation.");

        sb.AppendLine(
            "The integrated risk decision does not replace the legacy verification result.");

        sb.AppendLine();
    }

    public static string FormatLimitations(
        IntegratedRiskAnalysisResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        var sb = new StringBuilder();

        AppendItems(sb, result.Limitations);

        sb.AppendLine("[General Interpretation Limits]");

        sb.AppendLine(
            "- Risk indicators do not establish successful exploitation.");

        sb.AppendLine(
            "- NoRiskIndicatorsObserved is not a declaration of package safety.");

        sb.AppendLine(
            "- Path and ProductCode matching do not establish identical file contents.");

        sb.AppendLine(
            "- Evidence linkage does not establish evidence authenticity.");

        sb.AppendLine(
            "- Historical execution and current access observations may refer to different times.");

        sb.AppendLine(
            "- AccessRestricted does not prove that an object is protected from every modification method.");

        sb.AppendLine(
            "- SupportedRisk does not establish successful unauthorized privilege escalation.");

        sb.AppendLine(
            "- Package names, identifiers and local paths may contain sensitive information.");

        sb.AppendLine(
            "- Display values exceeding the formatter limit are truncated.");

        return sb.ToString();
    }

    public static string DescribeRisk(
        IntegratedRiskStatus risk)
    {
        return risk switch
        {
            IntegratedRiskStatus.SupportedRisk =>
                "Risk conditions are supported by the available evidence. " +
                "Successful unauthorized privilege escalation is not established.",

            IntegratedRiskStatus.PotentialRisk =>
                "Potential risk indicators were observed. " +
                "Additional evidence is required.",

            IntegratedRiskStatus.ReviewRequired =>
                "Additional security review is required.",

            IntegratedRiskStatus.InsufficientEvidence =>
                "Available evidence is insufficient to determine the risk conditions.",

            IntegratedRiskStatus.NoRiskIndicatorsObserved =>
                "No applicable risk indicators were observed within the evaluated scope. " +
                "This is not a declaration of safety.",

            _ =>
                "The integrated risk decision has not been established."
        };
    }

    private static void AppendSection(
        StringBuilder sb,
        string title)
    {
        sb.AppendLine(
            "==================================================");

        sb.AppendLine(title);

        sb.AppendLine(
            "==================================================");
    }

    private static void AppendItems(
        StringBuilder sb,
        IEnumerable<string> items)
    {
        var values = items
            .Where(x => !string.IsNullOrWhiteSpace(x))
            .Distinct(StringComparer.Ordinal)
            .ToList();

        if (values.Count == 0)
        {
            sb.AppendLine("None reported.");
        }
        else
        {
            foreach (var item in values)
            {
                sb.AppendLine("- " + SafeDisplay(item));
            }
        }

        sb.AppendLine();
    }

    private static void Append(
        StringBuilder sb,
        string name,
        object? value)
    {
        string display = value switch
        {
            null => "Not available",

            DateTimeOffset timestamp =>
                timestamp.ToUniversalTime().ToString(
                    "O",
                    CultureInfo.InvariantCulture),

            IFormattable formattable =>
                formattable.ToString(
                    null,
                    CultureInfo.InvariantCulture),

            _ => value.ToString() ?? ""
        };

        sb.AppendLine(
            $"{name}: {SafeDisplay(display)}");
    }

    // 외부 입력이 보고서의 새 항목으로 위장하지 않도록 제어 문자 제한
    private static string SafeDisplay(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return "(not available)";

        int length = Math.Min(
            value.Length,
            MaxDisplayValueLength);

        var sb = new StringBuilder(length);

        for (int i = 0; i < length; i++)
        {
            char c = value[i];

            var category =
                char.GetUnicodeCategory(c);

            if (char.IsControl(c) ||
                category == UnicodeCategory.Format ||
                category == UnicodeCategory.LineSeparator ||
                category == UnicodeCategory.ParagraphSeparator)
            {
                sb.Append(' ');
            }
            else
            {
                sb.Append(c);
            }
        }

        if (value.Length > MaxDisplayValueLength)
        {
            sb.Append(" [TRUNCATED]");
        }

        return sb.ToString();
    }
}
